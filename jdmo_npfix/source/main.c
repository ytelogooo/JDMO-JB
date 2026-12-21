/*
 * Online sign-in part of JDMO-JB (see plugin/plugin.c).
 *
 * Lets the game play online on the JDMO community server without a PSN sign-in:
 *   - answers the game's PSN sign-in and auth calls locally,
 *   - signs in to JDMO with a passkey stored on the console and fetches a game ticket,
 *   - puts that ticket into the game's Ubisoft session request.
 *
 * Files in /data:
 *   jdmo_authtoken.txt                       JDMO Hub token (needed once; refreshed every launch)
 *   jdmo_pk.bin, jdmo_cred.bin, jdmo_uh.txt  passkey, created on first launch
 *   jdmo_name.txt                            optional in-game name
 *   jdmo_npfix.log                           log (tokens, tickets and the public IP are redacted)
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include "webauthn.h"
#include "jdmo_jb.h"

#include "plugin_common.h"
#include "Common.h"
#include "Detour.h"

#define FAKE_ONLINE_ID                "JDMOPlayer"
#define NAMEPATH                      "/data/jdmo_name.txt"
#define FAKE_ACCOUNT_BASE             0x0001000000000000ULL
#define SCE_NP_STATE_SIGNED_IN        2
#define NP_MGR_SIGNIN_STATE_SIGNED_IN 3
#define LOGPATH                       "/data/jdmo_npfix.log"
#define SYSMODULE_RANDOM              0x00BA

/* ---- Logging ------------------------------------------------------------- */

static int slen(const char *s) {
    int n = 0;
    while (s[n])
        n++;
    return n;
}
/* Each launch starts a fresh log, and a session stops logging at LOG_CAP bytes so nothing on the
 * network can fill the console's storage through it. */
#define LOG_CAP (512 * 1024)
static int g_log_used;
static void logbuf(const char *s, int len) {
    if (g_log_used + len > LOG_CAP) {
        static const char full[] = "log limit reached; nothing more is logged this session\n";
        if (g_log_used <= LOG_CAP) {
            g_log_used = LOG_CAP + 1;
            int fd = open(LOGPATH, O_WRONLY | O_APPEND, 0644);
            if (fd >= 0) {
                write(fd, full, sizeof(full) - 1);
                close(fd);
            }
        }
        return;
    }
    g_log_used += len;
    int fd = open(LOGPATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        write(fd, s, len);
        close(fd);
    }
}
static void log_reset(void) {
    int fd = open(LOGPATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0)
        close(fd);
    g_log_used = 0;
}
static void logs(const char *s) {
    logbuf(s, slen(s));
}
static void loghex(const char *label, uint64_t v) {
    char b[96];
    int i = 0;
    const char *hx = "0123456789abcdef";
    while (*label)
        b[i++] = *label++;
    b[i++] = ' ';
    b[i++] = '0';
    b[i++] = 'x';
    for (int sh = 60; sh >= 0; sh -= 4)
        b[i++] = hx[(v >> sh) & 0xf];
    b[i++] = '\n';
    logbuf(b, i);
}
static void logcstr(const char *label, const char *s) {
    char b[300];
    int i = 0;
    while (*label && i < 40)
        b[i++] = *label++;
    if (s) {
        int n = 0;
        while (s[n] && n < 240 && i < 295)
            b[i++] = s[n++];
    } else {
        const char *z = "(null)";
        while (*z)
            b[i++] = *z++;
    }
    b[i++] = '\n';
    logbuf(b, i);
}

/* ---- Player identity ----------------------------------------------------- */

#define SCE_NP_ONLINEID_MAX_LENGTH 16
typedef struct SceNpOnlineId {
    char data[16];
    char term;
    char dummy[3];
} SceNpOnlineId;
typedef struct SceNpId {
    SceNpOnlineId handle;
    uint8_t opt[8];
    uint8_t reserved[8];
} SceNpId;
typedef uint64_t SceNpAccountId;
static SceNpAccountId fake_acct(int32_t u) {
    return FAKE_ACCOUNT_BASE | (uint64_t)(uint32_t)u;
}

static char g_online_id[SCE_NP_ONLINEID_MAX_LENGTH + 1] = FAKE_ONLINE_ID;
static int g_name_is_default = 1;

/* Loads the name from jdmo_name.txt: letters, digits, - and _, up to 16 characters. */
static void load_online_id(void) {
    int fd = open(NAMEPATH, O_RDONLY, 0);
    if (fd < 0) {
        logcstr("name: REMINDER no name set, using ", g_online_id);
        return;
    }
    char raw[64];
    int n = (int)read(fd, raw, sizeof(raw) - 1);
    close(fd);
    if (n <= 0) {
        logcstr("name: REMINDER name file empty, using ", g_online_id);
        return;
    }
    raw[n] = '\0';
    int s = 0;
    while (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')
        s++;
    char out[SCE_NP_ONLINEID_MAX_LENGTH + 1];
    int o = 0;
    for (int i = s; raw[i] && o < SCE_NP_ONLINEID_MAX_LENGTH; i++) {
        char c = raw[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            break;
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                 c == '_';
        if (ok)
            out[o++] = c;
    }
    out[o] = '\0';
    if (o == 0) {
        logcstr("name: REMINDER bad name chars, using ", g_online_id);
        return;
    }
    memcpy(g_online_id, out, o + 1);
    g_name_is_default = 0;
    logcstr("name: using ", g_online_id);
}

static void fill_oid(SceNpOnlineId *o) {
    if (!o)
        return;
    memset(o, 0, sizeof(*o));
    strncpy(o->data, g_online_id, SCE_NP_ONLINEID_MAX_LENGTH);
    o->term = '\0';
}
typedef int64_t (*gen_t)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t);

/* ---- PSN stubs --------------------------------------------------------------
 * Report the console as signed in and hand back placeholder ids, codes and tokens.
 * The game only needs these calls to succeed; JDMO does the real authentication.
 */

static int32_t (*sceNpCheckNpAvailabilityA)(int32_t, int32_t);
static int32_t (*sceNpGetState)(int32_t, int32_t *);
static int32_t (*sceNpGetOnlineId)(int32_t, SceNpOnlineId *);
static int32_t (*sceNpGetNpId)(int32_t, SceNpId *);
static int32_t (*sceNpGetAccountIdA)(int32_t, SceNpAccountId *);
static int32_t (*sceNpManagerIntGetSigninState)(int32_t, int32_t *);
static HOOK_INIT(sceNpCheckNpAvailabilityA);
static HOOK_INIT(sceNpGetState);
static HOOK_INIT(sceNpGetOnlineId);
static HOOK_INIT(sceNpGetNpId);
static HOOK_INIT(sceNpGetAccountIdA);
static HOOK_INIT(sceNpManagerIntGetSigninState);
static void logcap(const char *s, int *cnt) {
    if (*cnt < 40) {
        (*cnt)++;
        logs(s);
    }
}
static int32_t sceNpCheckNpAvailabilityA_hook(int32_t a, int32_t b) {
    (void)a;
    (void)b;
    static int c = 0;
    logcap("CALL CheckNpAvailabilityA -> 0\n", &c);
    return 0;
}
static int32_t sceNpGetState_hook(int32_t u, int32_t *s) {
    (void)u;
    if (s)
        *s = SCE_NP_STATE_SIGNED_IN;
    static int c = 0;
    logcap("CALL GetState -> SIGNED_IN(2)\n", &c);
    return 0;
}
static int32_t sceNpGetOnlineId_hook(int32_t u, SceNpOnlineId *p) {
    (void)u;
    fill_oid(p);
    return 0;
}
static int32_t sceNpGetNpId_hook(int32_t u, SceNpId *p) {
    (void)u;
    if (p) {
        memset(p, 0, sizeof(*p));
        fill_oid(&p->handle);
    }
    return 0;
}
static int32_t sceNpGetAccountIdA_hook(int32_t u, SceNpAccountId *p) {
    if (p)
        *p = fake_acct(u);
    return 0;
}

static int32_t sceNpManagerIntGetSigninState_hook(int32_t userId, int32_t *state) {
    (void)userId;
    if (state)
        *state = NP_MGR_SIGNIN_STATE_SIGNED_IN;
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE GetSigninState -> 3\n");
    }
    return 0;
}

static int32_t (*sceNpPollAsync)(int32_t, int32_t *);
static int32_t (*sceNpAuthPollAsync)(int32_t, int32_t *);
static HOOK_INIT(sceNpPollAsync);
static HOOK_INIT(sceNpAuthPollAsync);
static int32_t sceNpPollAsync_hook(int32_t reqId, int32_t *presult) {
    (void)reqId;
    if (presult)
        *presult = 0;
    static int c = 0;
    logcap("FAKE PollAsync -> done, result 0\n", &c);
    return 0;
}
static int32_t sceNpAuthPollAsync_hook(int32_t reqId, int32_t *presult) {
    (void)reqId;
    if (presult)
        *presult = 0;
    static int c = 0;
    logcap("FAKE AuthPollAsync -> done, result 0\n", &c);
    return 0;
}

#define FAKE_AUTH_CODE  "jdmo_fake_authorization_code_000000000000"
#define AUTH_CODE_BUFSZ 0x80
static int32_t (*sceNpAuthGetAuthorizationCodeA)(int32_t, void *, void *, int32_t *);
static int32_t (*sceNpAuthGetAuthorizationCode)(int32_t, void *, void *, int32_t *);
static HOOK_INIT(sceNpAuthGetAuthorizationCodeA);
static HOOK_INIT(sceNpAuthGetAuthorizationCode);
static int32_t sceNpAuthGetAuthorizationCodeA_hook(int32_t reqId, void *param, void *pCode,
                                                   int32_t *pIssuerId) {
    (void)reqId;
    (void)param;
    if (pCode) {
        memset(pCode, 0, AUTH_CODE_BUFSZ);
        strncpy((char *)pCode, FAKE_AUTH_CODE, AUTH_CODE_BUFSZ - 1);
    }
    if (pIssuerId)
        *pIssuerId = 1;
    static int c = 0;
    logcap("FAKE GetAuthorizationCodeA -> 0 (dummy code)\n", &c);
    return 0;
}
static int32_t sceNpAuthGetAuthorizationCode_hook(int32_t reqId, void *param, void *pCode,
                                                  int32_t *pIssuerId) {
    (void)reqId;
    (void)param;
    if (pCode) {
        memset(pCode, 0, AUTH_CODE_BUFSZ);
        strncpy((char *)pCode, FAKE_AUTH_CODE, AUTH_CODE_BUFSZ - 1);
    }
    if (pIssuerId)
        *pIssuerId = 1;
    static int c = 0;
    logcap("FAKE GetAuthorizationCode -> 0 (dummy code)\n", &c);
    return 0;
}

#define FAKE_VSH_TOKEN   "jdmo-vsh-0000000000000000000000000000000000000000"
#define FAKE_TITLE_TOKEN "jdmo-title-0000000000000000000000000000000000000000"
#define VSH_TOKEN_BUFSZ  0x108

static int32_t (*sceNpManagerIntGetVshAccessToken)(int32_t, int32_t, void *);
static int32_t (*sceNpAsmClientGetNpTitleTokenA)(int32_t, int32_t, void *, int32_t);
static int32_t (*sceNpAsmClientCreateResourceContext)(void *, int32_t *);
static int32_t (*sceNpAsmClientCreateRequest2)(int32_t, int32_t, int32_t, int32_t);
static int32_t (*sceNpAsmClientDeleteRequest)(int32_t);
static int32_t (*sceNpAsmClientDeleteResourceContext)(int32_t);
static HOOK_INIT(sceNpManagerIntGetVshAccessToken);
static HOOK_INIT(sceNpAsmClientGetNpTitleTokenA);
static HOOK_INIT(sceNpAsmClientCreateResourceContext);
static HOOK_INIT(sceNpAsmClientCreateRequest2);
static HOOK_INIT(sceNpAsmClientDeleteRequest);
static HOOK_INIT(sceNpAsmClientDeleteResourceContext);

static int32_t sceNpManagerIntGetVshAccessToken_hook(int32_t a, int32_t b, void *out) {
    (void)a;
    (void)b;
    if (out) {
        memset(out, 0, VSH_TOKEN_BUFSZ);
        strncpy((char *)out, FAKE_VSH_TOKEN, VSH_TOKEN_BUFSZ - 1);
    }
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE GetVshAccessToken -> 0\n");
    }
    return 0;
}
static int32_t sceNpAsmClientCreateResourceContext_hook(void *ctx, int32_t *outResId) {
    (void)ctx;
    if (outResId)
        *outResId = 1;
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE AsmCreateResourceContext -> 0\n");
    }
    return 0;
}
static int32_t sceNpAsmClientCreateRequest2_hook(int32_t resId, int32_t b, int32_t c, int32_t d) {
    (void)resId;
    (void)b;
    (void)c;
    (void)d;
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE AsmCreateRequest2 -> 1\n");
    }
    return 1;
}
static int32_t sceNpAsmClientGetNpTitleTokenA_hook(int32_t a, int32_t b, void *out, int32_t c) {
    (void)a;
    (void)b;
    (void)c;
    if (out) {
        memset(out, 0, 0x100);
        strncpy((char *)out, FAKE_TITLE_TOKEN, 0xFF);
    }
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE GetNpTitleTokenA -> 0\n");
    }
    return 0;
}

static int32_t sceNpAsmClientDeleteRequest_hook(int32_t reqId) {
    (void)reqId;
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE AsmDeleteRequest -> 0\n");
    }
    return 0;
}
static int32_t sceNpAsmClientDeleteResourceContext_hook(int32_t resId) {
    (void)resId;
    static int once = 0;
    if (!once) {
        once = 1;
        logs("FAKE AsmDeleteResourceContext -> 0\n");
    }
    return 0;
}

/* PSN Web API calls (friends, presence, block lists) are answered with an empty 200. */
static int64_t (*sceNpWebApiCreateRequest)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t);
static int64_t (*sceNpWebApiSendRequest2)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t);
static int64_t (*sceNpWebApiReadData)(int64_t, void *, uint64_t);
static HOOK_INIT(sceNpWebApiCreateRequest);
static HOOK_INIT(sceNpWebApiSendRequest2);
static HOOK_INIT(sceNpWebApiReadData);
static int64_t sceNpWebApiCreateRequest_hook(int64_t ctx, int64_t ag, int64_t path, int64_t m, int64_t cp,
                                             int64_t pr) {
    logcstr("CreateRequest path=", (const char *)path);
    int64_t r = HOOK_CONTINUE(sceNpWebApiCreateRequest, gen_t, ctx, ag, path, m, cp, pr);
    loghex("  -> reqId", (uint64_t)r);
    return r;
}
static void try_install_auth(void);
static void logbody(const char *tag, const char *buf, int n);
static int64_t sceNpWebApiSendRequest2_hook(int64_t reqId, int64_t pData, int64_t dataSize, int64_t pResp,
                                            int64_t e, int64_t f) {
    (void)e;
    (void)f;
    try_install_auth();
    loghex("FAKE SendRequest2 reqId", (uint64_t)reqId);
    if (pData && dataSize > 0)
        logbody("  PUT body=", (const char *)pData, dataSize > 240 ? 240 : (int)dataSize);
    if (pResp) {
        *(int32_t *)pResp = 200;
    }
    return 0;
}
static int64_t sceNpWebApiReadData_hook(int64_t reqId, void *buf, uint64_t size) {
    (void)buf;
    (void)size;
    loghex("FAKE ReadData reqId", (uint64_t)reqId);
    return 0;
}

/* ---- Request tracking ---------------------------------------------------- */

static int contains_ci(const char *h, const char *n) {
    if (!h || !n)
        return 0;
    for (const char *p = h; *p; p++) {
        const char *a = p, *b = n;
        while (*a && *b) {
            char ca = *a, cb = *b;
            if (ca >= 'A' && ca <= 'Z')
                ca += 32;
            if (cb >= 'A' && cb <= 'Z')
                cb += 32;
            if (ca != cb)
                break;
            a++;
            b++;
        }
        if (!*b)
            return 1;
    }
    return 0;
}

enum req_class {
    REQ_NONE = 0,
    REQ_UBI_POPULATIONS = 1,
    REQ_UBI_PROFILES = 3,
    REQ_UBI_PROFILE_ME = 4,
    REQ_JD_CONTENT = 5, /* JDMO game content (jmcs) */
    REQ_UBI_PARAMETERS = 6,
    REQ_UBI_OTHER = 7,
    REQ_UBI_MISC = 8,
    REQ_UBI_SESSION = 9,
};

#define UBI_MAX       256
#define BODY_POPS     "{\"populations\":[]}"
#define BODY_PROFILES "{\"profiles\":[]}"
#define BODY_EMPTY    "{}"
static const char *ubi_body(int cls) {
    if (cls == REQ_UBI_POPULATIONS)
        return BODY_POPS;
    if (cls == REQ_UBI_PROFILES)
        return BODY_PROFILES;
    return BODY_EMPTY;
}

static int classify_req(const char *url) {
    if (!url)
        return REQ_NONE;
    if (contains_ci(url, "public-ubiservices")) {
        if (contains_ci(url, "/profiles/sessions"))
            return REQ_UBI_SESSION;
        if (contains_ci(url, "/parameters"))
            return REQ_UBI_PARAMETERS;
        if (contains_ci(url, "/populations"))
            return REQ_UBI_POPULATIONS;
        if (contains_ci(url, "/v3/profiles"))
            return REQ_UBI_PROFILES;
        if (contains_ci(url, "/profiles/me"))
            return REQ_UBI_PROFILE_ME;
        return REQ_UBI_OTHER;
    }
    if (contains_ci(url, "jd.ubisoft") || contains_ci(url, "just-dance") || contains_ci(url, "justdance") ||
        contains_ci(url, "jmcs"))
        return REQ_JD_CONTENT;
    if (contains_ci(url, "ubi"))
        return REQ_UBI_MISC;
    return REQ_NONE;
}

/* Ubisoft account endpoints JDMO doesn't serve: an auth failure there is answered with an empty 200. */
static int is_forge_cls(int c) {
    return c == REQ_UBI_POPULATIONS || c == REQ_UBI_PROFILES || c == REQ_UBI_PROFILE_ME || c == REQ_UBI_OTHER;
}
static int32_t g_ubi_reqs[UBI_MAX];
static int8_t g_ubi_cls[UBI_MAX];
static int32_t g_ubi_off[UBI_MAX];
static int8_t g_ubi_forge[UBI_MAX];
static int g_ubi_w = 0;
static int ubi_idx(int32_t r) {
    if (r <= 0)
        return -1;
    for (int i = 0; i < UBI_MAX; i++)
        if (g_ubi_reqs[i] == r)
            return i;
    return -1;
}
static int is_ubi(int32_t r) {
    return ubi_idx(r) >= 0;
}

static void mark_ubi(int32_t r, const char *url) {
    int i = ubi_idx(r);
    if (i < 0) {
        i = g_ubi_w % UBI_MAX;
        g_ubi_w++;
        g_ubi_reqs[i] = r;
    }
    g_ubi_cls[i] = (int8_t)classify_req(url);
    g_ubi_off[i] = 0;
    g_ubi_forge[i] = 0;
}
static int cls_of(int32_t r) {
    int i = ubi_idx(r);
    return i < 0 ? -1 : g_ubi_cls[i];
}
static int g_jmcs_hc = 0, g_jmcs_bc = 0;
static void logbody(const char *tag, const char *buf, int n) {
    if (n > 420)
        n = 420;
    char b[500];
    int i = 0;
    while (*tag && i < 40)
        b[i++] = *tag++;
    for (int k = 0; k < n && i < 495; k++) {
        char c = buf[k];
        b[i++] = (c >= 32 && c < 127) ? c : '.';
    }
    b[i++] = '\n';
    logbuf(b, i);
}
static void logbody_full(const char *tag, const char *buf, int n) {
    logs(tag);
    logs("\n");
    if (n > 8192)
        n = 8192;
    int off = 0;
    while (off < n) {
        int c = n - off;
        if (c > 400)
            c = 400;
        char b[460];
        int i = 0;
        for (int k = 0; k < c; k++) {
            char ch = buf[off + k];
            b[i++] = (ch >= 32 && ch < 127) ? ch : '.';
        }
        b[i++] = '\n';
        logbuf(b, i);
        off += c;
    }
}

/* Returned by a non-blocking sceHttpSendRequest that is still in progress. */
#define HTTP_BUSY 0x80431082u

static int heq(const char *a, const char *b) {
    if (!a || !b)
        return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca += 32;
        if (cb >= 'A' && cb <= 'Z')
            cb += 32;
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

/* ---- JDMO session -----------------------------------------------------------
 * The game's Ubisoft session request is sent with the JDMO ticket instead of a PSN
 * token. If no ticket can be fetched, a manually placed jdmo_ticket.txt is used.
 */

#define JDMO_TICKET_PATH "/data/jdmo_ticket.txt"
static char g_jdmo_ticket[2048];
static char g_jdmo_auth[2080];
static int g_jdmo_ready = 0;
static int g_jdmo_tried = 0;

#define JDMO_AUTHTOKEN_PATH "/data/jdmo_authtoken.txt"
#define JDMO_TICKET_URL     "https://hub-api.c0llydoll.com/auth/v1/get-ticket"
static char g_hubtoken[1200];
static char g_hubauth[1232];

/* Credentials end up in HTTP headers: printable ASCII only, no spaces or line breaks. */
static int header_safe(const char *s) {
    if (!s || !s[0])
        return 0;
    for (int i = 0; s[i]; i++)
        if ((unsigned char)s[i] < 0x21 || (unsigned char)s[i] > 0x7e || s[i] == '"')
            return 0;
    return 1;
}

static void build_jdmo_auth(void) {
    const char *pfx = "uplaypc_v1 t=";
    int i = 0;
    while (pfx[i]) {
        g_jdmo_auth[i] = pfx[i];
        i++;
    }
    int j = 0;
    while (g_jdmo_ticket[j] && i < (int)sizeof(g_jdmo_auth) - 1) {
        g_jdmo_auth[i++] = g_jdmo_ticket[j++];
    }
    g_jdmo_auth[i] = 0;
}

static const char *find_sub(const char *h, const char *n) {
    if (!h || !n)
        return 0;
    for (const char *p = h; *p; p++) {
        const char *a = p, *b = n;
        while (*a && *b && *a == *b) {
            a++;
            b++;
        }
        if (!*b)
            return p;
    }
    return 0;
}
static void load_jdmo_credentials(void);
static int32_t g_sess_reqs[32];
static int8_t g_sess_rqlog[32];
static int8_t g_sess_stlog[32];
static int32_t g_sess_off[32];
static int g_sess_n = 0;
static int sess_idx(int32_t r) {
    for (int i = 0; i < g_sess_n; i++)
        if (g_sess_reqs[i] == r)
            return i;
    return -1;
}
static void mark_sess(int32_t r) {
    int i = sess_idx(r);
    if (i < 0) {
        if (g_sess_n >= 32)
            return;
        i = g_sess_n++;
        g_sess_reqs[i] = r;
    }
    g_sess_rqlog[i] = 0;
    g_sess_stlog[i] = 0;
    g_sess_off[i] = 0;
}

static int32_t (*sceHttpCreateRequestWithURL2)(int32_t, const char *, const char *, uint64_t);
static int32_t (*sceHttpSendRequest)(int32_t, const void *, uint64_t);
static int32_t (*sceHttpGetStatusCode)(int32_t, int32_t *);
static int32_t (*sceHttpReadData)(int32_t, void *, uint64_t);
static int32_t (*sceHttpGetResponseContentLength)(int32_t, int32_t *, uint64_t *);
static int32_t (*sceHttpAddRequestHeader)(int32_t, const char *, const char *, uint32_t);
static HOOK_INIT(sceHttpCreateRequestWithURL2);
static HOOK_INIT(sceHttpSendRequest);
static HOOK_INIT(sceHttpGetStatusCode);
static HOOK_INIT(sceHttpReadData);
static HOOK_INIT(sceHttpGetResponseContentLength);
static HOOK_INIT(sceHttpAddRequestHeader);

/* ---- HTTPS client for npfix requests to the JDMO Hub --------------------- */

static int (*sceHttpInit)(int, int, uint64_t);
static int (*sceHttpCreateTemplate)(int, const char *, int, int);
static int (*sceHttpDeleteTemplate)(int);
static int (*sceHttpCreateConnectionWithURL)(int, const char *, int);
static int (*sceHttpDeleteConnection)(int);
static int (*sceHttpDeleteRequest)(int);
static int (*sceHttpSetNonblock)(int, int);
static int (*sceHttpsSetSslCallback)(int, void *, void *);
static int32_t (*sceHttpSetRequestContentLength)(int32_t, uint64_t);
static int (*sceRandomGetRandomNumber)(void *, uint64_t);
static int (*sceSysmoduleLoadModule)(uint16_t);

/* Continue the TLS handshake only if the system CA store verified the server's chain. */
static unsigned int g_last_verify_err = 0;
static int jdmo_ssl_cb(int libsslCtxId, unsigned int verifyError, void *const sslCert[], int certNum,
                       void *userArg) {
    (void)libsslCtxId;
    (void)sslCert;
    (void)certNum;
    (void)userArg;
    g_last_verify_err = verifyError;
    return verifyError == 0 ? 1 : 0;
}
static HOOK_INIT(sceHttpInit);
/* Every HTTP context the game creates; npfix borrows one that has SSL set up. */
static int g_game_http_ctx = -1;
#define JDMO_MAX_CTX 8
static int g_ctx_id[JDMO_MAX_CTX], g_ctx_ssl[JDMO_MAX_CTX], g_ctx_n = 0;
static int sceHttpInit_hook(int a, int b, uint64_t c) {
    int r = (int)HOOK_CONTINUE(sceHttpInit, gen_t, (int64_t)a, (int64_t)b, (int64_t)c, 0, 0, 0);
    loghex("sceHttpInit: libsslCtxId", (uint64_t)(uint32_t)b);
    loghex("sceHttpInit:  -> http ctx", (uint64_t)(uint32_t)r);
    if (r > 0 && g_ctx_n < JDMO_MAX_CTX) {
        g_ctx_id[g_ctx_n] = r;
        g_ctx_ssl[g_ctx_n] = b;
        g_ctx_n++;
    }
    if (r > 0 && g_game_http_ctx < 0) {
        g_game_http_ctx = r;
        loghex("captured game http ctx id", (uint64_t)(uint32_t)r);
    }
    return r;
}

static int (*sceHttpGetLastErrno)(int, int *);
static int (*sceHttpsGetSslError)(int, int *, unsigned int *);
static int (*sceHttpsEnableOption)(int, unsigned int);

static int jdmo_make_tmpl(int ctx) {
    int t = sceHttpCreateTemplate(ctx, "jdmo_npfix/1.0", 2 /* HTTP/1.1 */, 1);
    if (t < 0)
        return t;
    if (sceHttpSetNonblock)
        sceHttpSetNonblock(t, 0);
    if (sceHttpsEnableOption)
        sceHttpsEnableOption(t, 0x80 /* SNI */);
    if (sceHttpsSetSslCallback)
        sceHttpsSetSslCallback(t, (void *)jdmo_ssl_cb, NULL);
    return t;
}
static void jdmo_log_send_fail(int req, int sr) {
    loghex("  send failed, ret", (uint64_t)(uint32_t)sr);
    if (sceHttpGetLastErrno) {
        int e = 0;
        sceHttpGetLastErrno(req, &e);
        loghex("  lastErrno", (uint64_t)(uint32_t)e);
    }
    if (sceHttpsGetSslError) {
        int e = 0;
        unsigned int d = 0;
        sceHttpsGetSslError(req, &e, &d);
        loghex("  sslErr", (uint64_t)(uint32_t)e);
        loghex("  sslDetail", (uint64_t)d);
    }
}

/* ---- Log redaction: keep credentials and the public IP out of the log ---- */

static int mem_has(const char *d, int n, const char *k) {
    int kl = 0;
    while (k[kl])
        kl++;
    for (int i = 0; i + kl <= n; i++) {
        int j = 0;
        while (j < kl && d[i + j] == k[j])
            j++;
        if (j == kl)
            return 1;
    }
    return 0;
}
static int has_secret(const char *d, int n) {
    return mem_has(d, n, "icket") || mem_has(d, n, "essionKey") || mem_has(d, n, "essionId") ||
           mem_has(d, n, "\"token\"") || mem_has(d, n, "Ubi_v1") || mem_has(d, n, "Bearer ");
}

static void mask_public_ip(char *d, int n) {
    const char *k = "\"publicIp\":\"";
    int kl = 0;
    while (k[kl])
        kl++;
    for (int i = 0; i + kl <= n; i++) {
        int j = 0;
        while (j < kl && d[i + j] == k[j])
            j++;
        if (j == kl) {
            int q = i + kl;
            while (q < n && d[q] != '"') {
                d[q] = 'x';
                q++;
            }
            i = q;
        }
    }
}

static int looks_binary(const char *d, int n) {
    int m = n < 64 ? n : 64, bad = 0;
    for (int i = 0; i < m; i++) {
        unsigned char c = (unsigned char)d[i];
        if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c > 126)
            bad++;
    }
    return m > 0 && bad * 8 > m;
}
static int is_secret_hdr(const char *h) {
    return h && (contains_ci(h, "authorization") || contains_ci(h, "session") || contains_ci(h, "ticket") ||
                 contains_ci(h, "token") || contains_ci(h, "cookie"));
}

/* ---- Passkey sign-in --------------------------------------------------------
 * First launch: the Hub token authorises registering a passkey generated on the console.
 * Every launch: sign in with that passkey, store the fresh Hub token, then fetch a ticket.
 */

#define JDMO_HUB_URL      "https://hub-api.c0llydoll.com"
#define JDMO_LOGIN_START  JDMO_HUB_URL "/passkeys/v1/login/start"
#define JDMO_LOGIN_FIN    JDMO_HUB_URL "/passkeys/v1/login/finish"
#define JDMO_REG_START    JDMO_HUB_URL "/passkeys/v1/register/start"
#define JDMO_REG_FIN      JDMO_HUB_URL "/passkeys/v1/register/finish"
#define JDMO_PK_PATH      "/data/jdmo_pk.bin"
#define JDMO_CRED_PATH    "/data/jdmo_cred.bin"
#define JDMO_UH_PATH      "/data/jdmo_uh.txt"
#define JDMO_ORIGIN_URL   "https://c0llydoll.com"
#define JDMO_RPID_DEFAULT "c0llydoll.com"

/* Minimal JSON string lookups; output is bounded by outsz. */
static int pk_jstr(const char *src, const char *key, char *out, int outsz) {
    const char *p = find_sub(src, key);
    if (!p)
        return 0;
    p += strlen(key);
    int o = 0;
    while (*p && *p != '\"' && o < outsz - 1)
        out[o++] = *p++;
    out[o] = 0;
    return o;
}

static int pk_jstr_after(const char *src, const char *prefix, const char *key, char *out, int outsz) {
    const char *p = find_sub(src, prefix);
    if (!p)
        return 0;
    p += strlen(prefix);
    const char *q = find_sub(p, key);
    if (!q)
        return 0;
    q += strlen(key);
    int o = 0;
    while (*q && *q != '\"' && o < outsz - 1)
        out[o++] = *q++;
    out[o] = 0;
    return o;
}

/* Server values must be plain base64url/id characters before they go back into JSON. */
static int pk_safe(const char *s) {
    if (!s || !s[0])
        return 0;
    for (int i = 0; s[i]; i++) {
        char c = s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                 c == '_' || c == '.' || c == '=';
        if (!ok)
            return 0;
    }
    return 1;
}

/* The passkey is only ever used for c0llydoll.com. */
static int pk_rpid_ok(const char *rp) {
    const char *d = JDMO_RPID_DEFAULT;
    int i = 0;
    while (d[i] && rp[i] == d[i])
        i++;
    return d[i] == 0 && rp[i] == 0;
}

/* Key generation and signing use the console CSPRNG and fail rather than run without it. */
static int npfix_wa_rng(uint8_t *d, unsigned n) {
    if (!sceRandomGetRandomNumber)
        return 0;
    unsigned off = 0;
    while (off < n) {
        unsigned c = (n - off) > 64 ? 64 : (n - off);
        if (sceRandomGetRandomNumber(d + off, c) != 0)
            return 0;
        off += c;
    }
    return 1;
}

static int pk_http(int tmpl, const char *method, const char *url, const char *bearer, const char *body,
                   int blen, char *resp, int rsz) {
    int conn = sceHttpCreateConnectionWithURL(tmpl, url, 1);
    int req = (conn >= 0)
                  ? sceHttpCreateRequestWithURL2(conn, method, url, (body && blen > 0) ? (uint64_t)blen : 0)
                  : -1;
    int status = 0;
    if (req >= 0) {
        if (body && blen > 0)
            sceHttpAddRequestHeader(req, "Content-Type", "application/json", 0);
        sceHttpAddRequestHeader(req, "Accept", "application/json", 0);
        if (bearer && bearer[0]) {
            static char authhdr[1400];
            int an = snprintf(authhdr, sizeof(authhdr), "Bearer %s", bearer);
            if (an > 0 && an < (int)sizeof(authhdr))
                sceHttpAddRequestHeader(req, "Authorization", authhdr, 0);
        }
        if (sceHttpSetRequestContentLength)
            sceHttpSetRequestContentLength(req, (body && blen > 0) ? (uint64_t)blen : 0);
        int sr = (body && blen > 0) ? sceHttpSendRequest(req, body, (uint64_t)blen)
                                    : sceHttpSendRequest(req, NULL, 0);
        sceHttpGetStatusCode(req, &status);
        if (sr >= 0) {
            int total = 0;
            while (total < rsz - 1) {
                int n = sceHttpReadData(req, resp + total, (uint64_t)(rsz - 1 - total));
                if (n <= 0)
                    break;
                total += n;
            }
            resp[total] = 0;
        } else {
            resp[0] = 0;
            jdmo_log_send_fail(req, sr);
        }
    }
    if (req >= 0)
        sceHttpDeleteRequest(req);
    if (conn >= 0)
        sceHttpDeleteConnection(conn);
    return status;
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--)
        *v++ = 0;
}

/* Registers a passkey if none is stored yet and a Hub token is present. */
static void jdmo_passkey_bootstrap(void) {
    if (g_game_http_ctx < 0)
        return;

    {
        int fd = open(JDMO_PK_PATH, O_RDONLY, 0);
        if (fd >= 0) {
            close(fd);
            int f2 = open(JDMO_CRED_PATH, O_RDONLY, 0);
            if (f2 >= 0) {
                close(f2);
                return;
            }
        }
    }

    char bearer[1200] = {0};
    {
        int fd = open(JDMO_AUTHTOKEN_PATH, O_RDONLY, 0);
        if (fd < 0) {
            logs("passkey: no passkey + no token -> put Hub token in /data/jdmo_authtoken.txt\n");
            return;
        }
        int n = read(fd, bearer, sizeof(bearer) - 1);
        close(fd);
        if (n <= 0) {
            logs("passkey: token file empty -> cannot register\n");
            return;
        }
        bearer[n] = 0;
        while (n > 0) {
            char c = bearer[n - 1];
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
                bearer[--n] = 0;
            else
                break;
        }
    }
    if (!sceHttpCreateTemplate || !sceHttpCreateConnectionWithURL || !sceHttpCreateRequestWithURL2 ||
        !sceHttpAddRequestHeader || !sceHttpSendRequest || !sceHttpGetStatusCode || !sceHttpReadData) {
        logs("passkey: http symbols missing (register)\n");
        return;
    }
    int tmpl = jdmo_make_tmpl(g_game_http_ctx);
    if (tmpl < 0) {
        logs("passkey: reg template failed\n");
        return;
    }

    static char resp[16384];
    int st = pk_http(tmpl, "POST", JDMO_REG_START, bearer, NULL, 0, resp, sizeof(resp));
    loghex("passkey: register/start status", (uint64_t)(uint32_t)st);
    if (st == 200) {
        char challengeId[128] = {0}, challenge[256] = {0}, rpId[128] = {0}, uh[256] = {0};
        pk_jstr(resp, "\"challengeId\":\"", challengeId, sizeof(challengeId));
        pk_jstr(resp, "\"challenge\":\"", challenge, sizeof(challenge));
        if (!pk_jstr_after(resp, "\"rp\":", "\"id\":\"", rpId, sizeof(rpId))) {
            const char *d = JDMO_RPID_DEFAULT;
            int i = 0;
            while (d[i]) {
                rpId[i] = d[i];
                i++;
            }
            rpId[i] = 0;
        }
        pk_jstr_after(resp, "\"user\":", "\"id\":\"", uh, sizeof(uh));
        if (!pk_rpid_ok(rpId))
            logs("passkey: register/start rpId is not c0llydoll.com -> refusing\n");
        else if (!pk_safe(challengeId) || !pk_safe(challenge) || (uh[0] && !pk_safe(uh)))
            logs("passkey: register/start values malformed -> refusing\n");
        else if (challengeId[0] && challenge[0]) {
            uint8_t priv[32], pub[64], cred[32];
            if (wa_keygen(priv, pub, cred)) {
                static char respjson[4096];
                int rl = wa_registration_response(challenge, JDMO_ORIGIN_URL, rpId, pub, cred, 32, respjson,
                                                  sizeof(respjson));
                if (rl > 0) {
                    static char reqbody[6144];
                    int bl =
                        snprintf(reqbody, sizeof(reqbody),
                                 "{\"challengeId\":\"%s\",\"response\":%s,\"name\":\"PS4 (jdmo_npfix)\"}",
                                 challengeId, respjson);
                    if (bl < 0 || bl >= (int)sizeof(reqbody)) {
                        logs("passkey: register body too large -> abort\n");
                    } else {
                        st = pk_http(tmpl, "POST", JDMO_REG_FIN, bearer, reqbody, bl, resp, sizeof(resp));
                        loghex("passkey: register/finish status", (uint64_t)(uint32_t)st);
                        if (st == 200) {
                            int ok = 1;
                            {
                                int fd = open(JDMO_PK_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                                if (fd >= 0) {
                                    if (write(fd, priv, 32) != 32)
                                        ok = 0;
                                    close(fd);
                                } else
                                    ok = 0;
                            }
                            {
                                int fd = open(JDMO_CRED_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                                if (fd >= 0) {
                                    if (write(fd, cred, 32) != 32)
                                        ok = 0;
                                    close(fd);
                                } else
                                    ok = 0;
                            }
                            if (uh[0]) {
                                int fd = open(JDMO_UH_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                                if (fd >= 0) {
                                    write(fd, uh, strlen(uh));
                                    close(fd);
                                }
                            }
                            logs(ok ? "passkey: registered + stored on this console\n"
                                    : "passkey: registered but key store FAILED\n");
                        }
                    }
                } else
                    logs("passkey: reg response build failed\n");
            } else
                logs("passkey: keygen failed\n");
            wipe(priv, sizeof(priv));
        } else
            logs("passkey: register/start parse failed\n");
    }
    if (sceHttpDeleteTemplate)
        sceHttpDeleteTemplate(tmpl);
}

/* Signs in with the stored passkey and writes a fresh Hub token. */
static void jdmo_passkey_refresh(void) {
    if (g_game_http_ctx < 0)
        return;
    uint8_t priv[32], cred[32];
    char uh[256] = {0};
    {
        int fd = open(JDMO_PK_PATH, O_RDONLY, 0);
        if (fd < 0) {
            logs("passkey: none registered -> using existing token\n");
            return;
        }
        int n = read(fd, priv, 32);
        close(fd);
        if (n != 32) {
            logs("passkey: pk short\n");
            return;
        }
    }
    {
        int fd = open(JDMO_CRED_PATH, O_RDONLY, 0);
        if (fd < 0) {
            logs("passkey: no cred\n");
            wipe(priv, sizeof(priv));
            return;
        }
        int n = read(fd, cred, 32);
        close(fd);
        if (n != 32) {
            logs("passkey: cred short\n");
            wipe(priv, sizeof(priv));
            return;
        }
    }
    {
        int fd = open(JDMO_UH_PATH, O_RDONLY, 0);
        if (fd >= 0) {
            int n = read(fd, uh, sizeof(uh) - 1);
            close(fd);
            if (n > 0)
                uh[n] = 0;
        }
    }
    if (!sceHttpCreateTemplate || !sceHttpCreateConnectionWithURL || !sceHttpCreateRequestWithURL2 ||
        !sceHttpAddRequestHeader || !sceHttpSendRequest || !sceHttpGetStatusCode || !sceHttpReadData) {
        logs("passkey: http symbols missing\n");
        wipe(priv, sizeof(priv));
        return;
    }
    int tmpl = jdmo_make_tmpl(g_game_http_ctx);
    if (tmpl < 0) {
        logs("passkey: template create failed\n");
        wipe(priv, sizeof(priv));
        return;
    }

    static char resp[16384];
    int st = pk_http(tmpl, "POST", JDMO_LOGIN_START, NULL, NULL, 0, resp, sizeof(resp));
    loghex("passkey: login/start status", (uint64_t)(uint32_t)st);
    if (st == 200) {
        char challengeId[128] = {0}, challenge[256] = {0}, rpId[128] = {0};
        pk_jstr(resp, "\"challengeId\":\"", challengeId, sizeof(challengeId));
        pk_jstr(resp, "\"challenge\":\"", challenge, sizeof(challenge));
        if (!pk_jstr(resp, "\"rpId\":\"", rpId, sizeof(rpId))) {
            const char *d = JDMO_RPID_DEFAULT;
            int i = 0;
            while (d[i]) {
                rpId[i] = d[i];
                i++;
            }
            rpId[i] = 0;
        }
        if (!pk_rpid_ok(rpId))
            logs("passkey: login/start rpId is not c0llydoll.com -> refusing\n");
        else if (!pk_safe(challengeId) || !pk_safe(challenge) || (uh[0] && !pk_safe(uh)))
            logs("passkey: login/start values malformed -> refusing\n");
        else if (challengeId[0] && challenge[0]) {
            static char respjson[4096];
            int rl = wa_assertion_response(challenge, JDMO_ORIGIN_URL, rpId, priv, cred, 32,
                                           uh[0] ? uh : (const char *)0, respjson, sizeof(respjson));
            if (rl > 0) {
                static char reqbody[6144];
                int bl = snprintf(reqbody, sizeof(reqbody),
                                  "{\"challengeId\":\"%s\",\"response\":%s,\"isTauri\":false}", challengeId,
                                  respjson);
                if (bl < 0 || bl >= (int)sizeof(reqbody)) {
                    logs("passkey: login body too large -> abort\n");
                } else {
                    st = pk_http(tmpl, "POST", JDMO_LOGIN_FIN, NULL, reqbody, bl, resp, sizeof(resp));
                    loghex("passkey: login/finish status", (uint64_t)(uint32_t)st);
                    if (st == 200) {
                        char token[1200] = {0};
                        if (pk_jstr(resp, "\"token\":\"", token, sizeof(token)) && header_safe(token)) {
                            int fd = open(JDMO_AUTHTOKEN_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                            if (fd >= 0) {
                                write(fd, token, strlen(token));
                                close(fd);
                                logs("passkey: fresh token written\n");
                            } else
                                logs("passkey: token write failed\n");
                        } else
                            logs("passkey: no token in login response\n");
                    }
                }
            } else
                logs("passkey: assertion build failed\n");
        } else
            logs("passkey: login/start parse failed\n");
    }
    wipe(priv, sizeof(priv));
    if (sceHttpDeleteTemplate)
        sceHttpDeleteTemplate(tmpl);
}

/* Finds a game HTTP context that reaches the Hub over a certificate-verified connection. */
static int g_ctx_probed = 0;
static void jdmo_probe_ctx(void) {
    if (g_ctx_probed)
        return;
    g_ctx_probed = 1;
    static char pr[1024];
    loghex("probe: game http contexts seen", (uint64_t)(uint32_t)g_ctx_n);

    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < g_ctx_n; i++) {
            if ((pass == 0) != (g_ctx_ssl[i] > 0)) /* contexts with SSL first */
                continue;
            loghex("probe: ctx", (uint64_t)(uint32_t)g_ctx_id[i]);
            loghex("probe:   ssl", (uint64_t)(uint32_t)g_ctx_ssl[i]);
            g_last_verify_err = 0;
            int t = jdmo_make_tmpl(g_ctx_id[i]), st = 0;
            if (t >= 0) {
                st = pk_http(t, "GET", JDMO_TICKET_URL, NULL, NULL, 0, pr, sizeof(pr));
                sceHttpDeleteTemplate(t);
            }
            loghex("probe:   status", (uint64_t)(uint32_t)st);
            loghex("probe:   cert verifyErr", (uint64_t)g_last_verify_err);
            if (st > 0) {
                g_game_http_ctx = g_ctx_id[i];
                logs("probe: TLS to hub-api OK -> using this ctx\n");
                logs("probe: hub-api certificate VERIFIED\n");
                return;
            }
        }
    }
    g_game_http_ctx = -1;
    logs("probe: NO verified TLS connection to hub-api -> NOT sending any login data (see sslErr / verifyErr "
         "above)\n");
}

/* Exchanges the Hub token for a JDMO game ticket. */
static int jdmo_fetch_ticket(void) {
    if (g_game_http_ctx < 0) {
        logs("JDMO fetch: game HTTP ctx not captured yet -> cannot mint (use ticket file)\n");
        return 0;
    }
    jdmo_probe_ctx();
    if (g_game_http_ctx < 0)
        return 0;
    jdmo_passkey_bootstrap();
    jdmo_passkey_refresh();
    int fd = open(JDMO_AUTHTOKEN_PATH, O_RDONLY, 0);
    if (fd < 0) {
        logs("JDMO authtoken MISSING: " JDMO_AUTHTOKEN_PATH "\n");
        return 0;
    }
    int tn = read(fd, g_hubtoken, (int)sizeof(g_hubtoken) - 1);
    close(fd);
    if (tn <= 0) {
        logs("JDMO authtoken EMPTY\n");
        return 0;
    }
    while (tn > 0) {
        char c = g_hubtoken[tn - 1];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
            tn--;
        else
            break;
    }
    g_hubtoken[tn] = 0;
    if (!header_safe(g_hubtoken)) {
        logs("JDMO authtoken has unexpected characters (paste only the token) -> not used\n");
        return 0;
    }
    {
        const char *pfx = "Bearer ";
        int i = 0;
        while (pfx[i]) {
            g_hubauth[i] = pfx[i];
            i++;
        }
        int j = 0;
        while (g_hubtoken[j] && i < (int)sizeof(g_hubauth) - 1) {
            g_hubauth[i++] = g_hubtoken[j++];
        }
        g_hubauth[i] = 0;
    }
    if (!sceHttpCreateTemplate || !sceHttpCreateConnectionWithURL || !sceHttpCreateRequestWithURL2 ||
        !sceHttpAddRequestHeader || !sceHttpSendRequest || !sceHttpGetStatusCode || !sceHttpReadData) {
        logs("JDMO fetch: http symbols missing\n");
        return 0;
    }
    int tmpl = jdmo_make_tmpl(g_game_http_ctx);
    int conn = (tmpl >= 0) ? sceHttpCreateConnectionWithURL(tmpl, JDMO_TICKET_URL, 1) : -1;
    int req = (conn >= 0) ? sceHttpCreateRequestWithURL2(conn, "GET", JDMO_TICKET_URL, 0) : -1;
    loghex("JDMO fetch: tmpl", (uint64_t)(uint32_t)tmpl);
    loghex("JDMO fetch: conn", (uint64_t)(uint32_t)conn);
    loghex("JDMO fetch: req", (uint64_t)(uint32_t)req);
    int ok = 0;
    if (req >= 0) {
        sceHttpAddRequestHeader(req, "Authorization", g_hubauth, 0);
        sceHttpAddRequestHeader(req, "Accept", "application/json", 0);
        int sr = sceHttpSendRequest(req, NULL, 0);
        int status = 0;
        sceHttpGetStatusCode(req, &status);
        loghex("JDMO fetch: send ret", (uint64_t)(uint32_t)sr);
        if (sr < 0)
            jdmo_log_send_fail(req, sr);
        loghex("JDMO fetch: get-ticket HTTP status", (uint64_t)(uint32_t)status);
        if (sr >= 0 && status == 200) {
            char resp[4096];
            int total = 0;
            for (;;) {
                int n = sceHttpReadData(req, resp + total, (uint64_t)(sizeof(resp) - 1 - total));
                if (n <= 0)
                    break;
                total += n;
                if (total >= (int)sizeof(resp) - 1)
                    break;
            }
            resp[total] = 0;
            const char *t = find_sub(resp, "\"ticket\":\"");
            if (t) {
                t += 10;
                int k = 0;
                while (t[k] && t[k] != '\"' && k < (int)sizeof(g_jdmo_ticket) - 1) {
                    g_jdmo_ticket[k] = t[k];
                    k++;
                }
                g_jdmo_ticket[k] = 0;
                if (header_safe(g_jdmo_ticket)) {
                    build_jdmo_auth();
                    g_jdmo_ready = 1;
                    ok = 1;
                    loghex("JDMO fetch: ticket minted OK, len", (uint64_t)(uint32_t)k);
                } else {
                    g_jdmo_ticket[0] = 0;
                    logs("JDMO fetch: ticket has unexpected characters -> ignored\n");
                }
            } else
                logs("JDMO fetch: no \"ticket\" field in response (token expired? re-grab it)\n");
        } else
            logs("JDMO fetch: get-ticket not 200 (token likely expired -> re-grab authtoken)\n");
    } else
        logs("JDMO fetch: request/connection create failed\n");
    if (req >= 0)
        sceHttpDeleteRequest(req);
    if (conn >= 0)
        sceHttpDeleteConnection(conn);
    if (tmpl >= 0)
        sceHttpDeleteTemplate(tmpl);
    return ok;
}
static void load_jdmo_credentials(void) {
    if (g_jdmo_tried)
        return;
    g_jdmo_tried = 1;
    if (jdmo_fetch_ticket()) {
        logs("JDMO: ticket minted in-console from Hub token\n");
        return;
    }

    int fd = open(JDMO_TICKET_PATH, O_RDONLY, 0);
    if (fd < 0) {
        logs("JDMO: no token fetch and no " JDMO_TICKET_PATH " -> session NOT injected\n");
        return;
    }
    int n = read(fd, g_jdmo_ticket, (int)sizeof(g_jdmo_ticket) - 1);
    close(fd);
    if (n <= 0) {
        logs("JDMO ticket file EMPTY\n");
        return;
    }
    while (n > 0) {
        char c = g_jdmo_ticket[n - 1];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
            n--;
        else
            break;
    }
    g_jdmo_ticket[n] = 0;
    if (!header_safe(g_jdmo_ticket)) {
        g_jdmo_ticket[0] = 0;
        logs("JDMO ticket file has unexpected characters -> ignored\n");
        return;
    }
    build_jdmo_auth();
    g_jdmo_ready = 1;
    loghex("JDMO ticket loaded from file, len", (uint64_t)(uint32_t)n);
}

/* ---- Game HTTP hooks ----------------------------------------------------- */

static int32_t sceHttpAddRequestHeader_hook(int32_t reqId, const char *name, const char *value,
                                            uint32_t mode) {
    const char *nv = value;
    if (sess_idx(reqId) >= 0 && name) {
        if (heq(name, "Authorization")) {
            logcstr("  SESSION hdr Authorization (orig)=", value ? value : "?");
            if (g_jdmo_ready) {
                nv = g_jdmo_auth;
                logs("  SESSION Authorization -> JDMO ticket (injected)\n");
            }
        } else if (heq(name, "Ubi-RequestedPlatformType")) {
            logcstr("  SESSION hdr platform (orig)=", value ? value : "?");
            if (g_jdmo_ready) {
                nv = "uplay";
                logs("  SESSION platform -> uplay (injected)\n");
            }
        } else if (heq(name, "Ubi-AppId")) {
            logcstr("  SESSION hdr Ubi-AppId=", value ? value : "?");
        }
    } else if (cls_of(reqId) == REQ_JD_CONTENT && name) {
        if (g_jmcs_hc < 60) {
            g_jmcs_hc++;
            logcstr("  JMCS hdr ", name);
            if (value)
                logcstr("       val= ", is_secret_hdr(name) ? "<redacted>" : value);
        }
    }
    return (int32_t)HOOK_CONTINUE(sceHttpAddRequestHeader, gen_t, (int64_t)reqId, (int64_t)name, (int64_t)nv,
                                  (int64_t)mode, 0, 0);
}
/* https://public-ubiservices.ubi.com/<...>/profiles/sessions, host matched exactly. */
static int is_ubi_session_url(const char *url) {
    static const char host[] = "https://public-ubiservices.ubi.com/";
    for (int i = 0; host[i]; i++) {
        char c = url[i];
        if (c >= 'A' && c <= 'Z')
            c += 32;
        if (c != host[i])
            return 0;
    }
    return contains_ci(url + sizeof(host) - 2, "/profiles/sessions");
}
static int32_t sceHttpCreateRequestWithURL2_hook(int32_t connId, const char *method, const char *url,
                                                 uint64_t clen) {
    int is_sess = (url && is_ubi_session_url(url) && method && (method[0] == 'P' || method[0] == 'p'));
    int32_t r = (int32_t)HOOK_CONTINUE(sceHttpCreateRequestWithURL2, gen_t, (int64_t)connId, (int64_t)method,
                                       (int64_t)url, (int64_t)clen, 0, 0);
    if (url && r > 0) {
        mark_ubi(r, url);
        if (is_sess) {
            load_jdmo_credentials();
            mark_sess(r);
            loghex("HTTP ** SESSION POST (injecting JDMO ticket) reqId", (uint64_t)(uint32_t)r);
            logcstr("  SESSION url=", url);
        } else {
            logcstr(cls_of(r) == REQ_JD_CONTENT ? "HTTP JD-CONTENT " : "HTTP req ", method ? method : "?");
            logcstr("  url=", url);
        }
    }
    return r;
}
static int32_t sceHttpSendRequest_hook(int32_t reqId, const void *postData, uint64_t size) {
    int si = sess_idx(reqId);
    if (si >= 0 && !g_sess_rqlog[si]) {
        g_sess_rqlog[si] = 1;
        loghex("  SESSION req body len", (uint64_t)size);
        if (postData && size > 0)
            logbody("  SESSION req body=", (const char *)postData, (int)(size > 512 ? 512 : size));
        logs("SESSION -> real send; JDMO proxy reply passed through (not forged)\n");
    }
    if (si < 0 && cls_of(reqId) == REQ_JD_CONTENT && postData && size > 0 && g_jmcs_bc < 1) {
        g_jmcs_bc++;
        int ln = size > 8192 ? 8192 : (int)size;
        if (has_secret((const char *)postData, ln))
            loghex("  JMCS req body <redacted: credentials>, len", (uint64_t)size);
        else {
            static char mb[8192];
            memcpy(mb, (const char *)postData, ln);
            mask_public_ip(mb, ln);
            logbody_full("  JMCS req body (FULL, publicIp masked):", mb, ln);
        }
    }
    int32_t r = (int32_t)HOOK_CONTINUE(sceHttpSendRequest, gen_t, (int64_t)reqId, (int64_t)postData,
                                       (int64_t)size, 0, 0, 0);
    if (si < 0 && is_ubi(reqId) && (uint32_t)r != HTTP_BUSY)
        loghex("HTTP ubi SendRequest done ret", (uint64_t)(uint32_t)r);
    return r;
}
static int32_t sceHttpGetStatusCode_hook(int32_t reqId, int32_t *statusCode) {
    int si = sess_idx(reqId);
    int32_t r =
        (int32_t)HOOK_CONTINUE(sceHttpGetStatusCode, gen_t, (int64_t)reqId, (int64_t)statusCode, 0, 0, 0, 0);
    if (si >= 0) {
        if (r == 0 && statusCode) {
            if (!g_sess_stlog[si]) {
                g_sess_stlog[si] = 1;
                loghex("SESSION real JDMO proxy status (201=OK, 401=ticket rejected)",
                       (uint64_t)(uint32_t)*statusCode);
            }
        }
        return r;
    }
    int ui = ubi_idx(reqId);
    if (ui >= 0 && r == 0 && statusCode) {
        int c = g_ubi_cls[ui];
        if (is_forge_cls(c) && (*statusCode == 401 || *statusCode == 403)) {
            if (!g_ubi_forge[ui]) {
                g_ubi_forge[ui] = 1;
                loghex("UBI auth 401->forging 200, cls", (uint64_t)(uint32_t)c);
            }
            *statusCode = 200;
        } else
            loghex(c == REQ_JD_CONTENT ? "HTTP JD-CONTENT STATUS" : "HTTP STATUS",
                   (uint64_t)(uint32_t)*statusCode);
    }
    return r;
}
static int32_t sceHttpGetResponseContentLength_hook(int32_t reqId, int32_t *result, uint64_t *contentLength) {
    int ui = ubi_idx(reqId);
    if (ui >= 0 && g_ubi_forge[ui]) {
        const char *b = ubi_body(g_ubi_cls[ui]);
        if (result)
            *result = 0;
        if (contentLength)
            *contentLength = (uint64_t)slen(b);
        return 0;
    }
    return (int32_t)HOOK_CONTINUE(sceHttpGetResponseContentLength, gen_t, (int64_t)reqId, (int64_t)result,
                                  (int64_t)contentLength, 0, 0, 0);
}
static int32_t sceHttpReadData_hook(int32_t reqId, void *data, uint64_t size) {
    int si = sess_idx(reqId);
    if (si >= 0) {
        int32_t n = (int32_t)HOOK_CONTINUE(sceHttpReadData, gen_t, (int64_t)reqId, (int64_t)data,
                                           (int64_t)size, 0, 0, 0);
        if (n > 0 && data) {
            if (has_secret((const char *)data, n))
                loghex("SESSION real JDMO proxy body <redacted: contains session credentials>, len",
                       (uint64_t)(uint32_t)n);
            else
                logbody_full("SESSION real JDMO proxy body:", (const char *)data, n);
        }
        return n;
    }
    int ui = ubi_idx(reqId);
    if (ui >= 0 && g_ubi_forge[ui]) {
        const char *b = ubi_body(g_ubi_cls[ui]);
        int total = slen(b);
        int off = g_ubi_off[ui];
        int rem = total - off;
        if (rem <= 0)
            return 0;
        int cp = size < (uint64_t)rem ? (int)size : rem;
        if (data && cp > 0) {
            memcpy(data, b + off, cp);
            g_ubi_off[ui] = off + cp;
        }
        if (off == 0)
            loghex("UBI forged body served, cls", (uint64_t)(uint32_t)g_ubi_cls[ui]);
        return cp;
    }
    int32_t n =
        (int32_t)HOOK_CONTINUE(sceHttpReadData, gen_t, (int64_t)reqId, (int64_t)data, (int64_t)size, 0, 0, 0);
    if (n > 0 && data) {
        int c = cls_of(reqId);
        if (c >= 1 && has_secret((const char *)data, n))
            loghex("HTTP body <redacted: credentials>, len", (uint64_t)(uint32_t)n);
        else if (c >= 1 && looks_binary((const char *)data, n)) {
        } else if (c == REQ_JD_CONTENT)
            logbody("JD-CONTENT BODY=", (const char *)data, n);
        else if (c >= 1)
            logbody("HTTP ubi BODY=", (const char *)data, n);
    }
    return n;
}

/* ---- Plugin entry points ------------------------------------------------- */

#define INSTALL(fn)                                                                                          \
    do {                                                                                                     \
        if (fn) {                                                                                            \
            Detour_Construct(&(Detour_##fn), DetourMode_x64);                                                \
            Detour_DetourFunction(&(Detour_##fn), (uint64_t)(fn), (void *)(&(fn##_hook)));                   \
            logs("  hooked " #fn "\n");                                                                      \
        } else                                                                                               \
            logs("  unresolved " #fn "\n");                                                                  \
    } while (0)
#define REMOVE(fn)                                                                                           \
    do {                                                                                                     \
        if (fn)                                                                                              \
            Detour_Destroy(&(Detour_##fn));                                                                  \
    } while (0)
static void rslv(int h, const char *name, void *out) {
    void **pp = (void **)out;
    *pp = NULL;
    if (h > 0)
        sys_dynlib_dlsym(h, name, pp);
    loghex(name, (uint64_t)*pp);
}

/* libSceNpAuth is loaded by the game later, so its hooks go in on first Web API use. */
static int g_auth_state = 0;
static void try_install_auth(void) {
    if (g_auth_state)
        return;
    int h = 0;
    int r = sys_dynlib_load_prx("libSceNpAuth.sprx", &h);
    if (r != 0 || h <= 0)
        return;
    g_auth_state = 1;
    logs("libSceNpAuth present -> installing auth hooks\n");
    loghex("hauth", (uint64_t)(uint32_t)h);
    rslv(h, "sceNpAuthGetAuthorizationCodeA", &sceNpAuthGetAuthorizationCodeA);
    rslv(h, "sceNpAuthGetAuthorizationCode", &sceNpAuthGetAuthorizationCode);
    rslv(h, "sceNpAuthPollAsync", &sceNpAuthPollAsync);
    INSTALL(sceNpAuthGetAuthorizationCodeA);
    INSTALL(sceNpAuthGetAuthorizationCode);
    INSTALL(sceNpAuthPollAsync);
}

void npfix_start(void) {
    log_reset();
    logs("=== JDMO-JB " JDMO_JB_VERSION ": online sign-in ===\n");
    load_online_id();
    int hmgr = 0, hweb = 0, hhttp = 0;
    sys_dynlib_load_prx("libSceNpManager.sprx", &hmgr);
    sys_dynlib_load_prx("libSceNpWebApi.sprx", &hweb);
    sys_dynlib_load_prx("libSceHttp.sprx", &hhttp);
    loghex("hmgr", (uint64_t)(uint32_t)hmgr);
    loghex("hweb", (uint64_t)(uint32_t)hweb);
    loghex("hhttp", (uint64_t)(uint32_t)hhttp);
    rslv(hhttp, "sceHttpCreateRequestWithURL2", &sceHttpCreateRequestWithURL2);
    rslv(hhttp, "sceHttpSendRequest", &sceHttpSendRequest);
    rslv(hhttp, "sceHttpGetStatusCode", &sceHttpGetStatusCode);
    rslv(hhttp, "sceHttpReadData", &sceHttpReadData);
    rslv(hhttp, "sceHttpGetResponseContentLength", &sceHttpGetResponseContentLength);
    rslv(hhttp, "sceHttpAddRequestHeader", &sceHttpAddRequestHeader);
    rslv(hhttp, "sceHttpInit", &sceHttpInit);
    rslv(hhttp, "sceHttpCreateTemplate", &sceHttpCreateTemplate);
    rslv(hhttp, "sceHttpDeleteTemplate", &sceHttpDeleteTemplate);
    rslv(hhttp, "sceHttpCreateConnectionWithURL", &sceHttpCreateConnectionWithURL);
    rslv(hhttp, "sceHttpDeleteConnection", &sceHttpDeleteConnection);
    rslv(hhttp, "sceHttpDeleteRequest", &sceHttpDeleteRequest);
    rslv(hhttp, "sceHttpSetNonblock", &sceHttpSetNonblock);
    rslv(hhttp, "sceHttpsSetSslCallback", &sceHttpsSetSslCallback);
    rslv(hhttp, "sceHttpSetRequestContentLength", &sceHttpSetRequestContentLength);
    rslv(hhttp, "sceHttpGetLastErrno", &sceHttpGetLastErrno);
    rslv(hhttp, "sceHttpsGetSslError", &sceHttpsGetSslError);
    rslv(hhttp, "sceHttpsEnableOption", &sceHttpsEnableOption);
    int hsm = 0;
    sys_dynlib_load_prx("libSceSysmodule.sprx", &hsm);
    rslv(hsm, "sceSysmoduleLoadModule", &sceSysmoduleLoadModule);
    if (sceSysmoduleLoadModule) {
        int rmod = sceSysmoduleLoadModule(SYSMODULE_RANDOM);
        loghex("sysmodule RANDOM ret", (uint64_t)(uint32_t)rmod);
    }
    int hrand = 0;
    sys_dynlib_load_prx("libSceRandom.sprx", &hrand);
    loghex("hrand", (uint64_t)(uint32_t)hrand);
    rslv(hrand, "sceRandomGetRandomNumber", &sceRandomGetRandomNumber);
    wa_set_rng(npfix_wa_rng);
    rslv(hmgr, "sceNpPollAsync", &sceNpPollAsync);
    rslv(hmgr, "sceNpCheckNpAvailabilityA", &sceNpCheckNpAvailabilityA);
    rslv(hmgr, "sceNpGetState", &sceNpGetState);
    rslv(hmgr, "sceNpGetOnlineId", &sceNpGetOnlineId);
    rslv(hmgr, "sceNpGetNpId", &sceNpGetNpId);
    rslv(hmgr, "sceNpGetAccountIdA", &sceNpGetAccountIdA);
    rslv(hmgr, "sceNpManagerIntGetSigninState", &sceNpManagerIntGetSigninState);
    rslv(hmgr, "sceNpManagerIntGetVshAccessToken", &sceNpManagerIntGetVshAccessToken);
    rslv(hmgr, "sceNpAsmClientGetNpTitleTokenA", &sceNpAsmClientGetNpTitleTokenA);
    rslv(hmgr, "sceNpAsmClientCreateResourceContext", &sceNpAsmClientCreateResourceContext);
    rslv(hmgr, "sceNpAsmClientCreateRequest2", &sceNpAsmClientCreateRequest2);
    rslv(hmgr, "sceNpAsmClientDeleteRequest", &sceNpAsmClientDeleteRequest);
    rslv(hmgr, "sceNpAsmClientDeleteResourceContext", &sceNpAsmClientDeleteResourceContext);
    rslv(hweb, "sceNpWebApiCreateRequest", &sceNpWebApiCreateRequest);
    rslv(hweb, "sceNpWebApiSendRequest2", &sceNpWebApiSendRequest2);
    rslv(hweb, "sceNpWebApiReadData", &sceNpWebApiReadData);
    INSTALL(sceNpPollAsync);
    INSTALL(sceNpCheckNpAvailabilityA);
    INSTALL(sceNpGetState);
    INSTALL(sceNpGetOnlineId);
    INSTALL(sceNpGetNpId);
    INSTALL(sceNpGetAccountIdA);
    INSTALL(sceNpManagerIntGetSigninState);
    INSTALL(sceNpManagerIntGetVshAccessToken);
    INSTALL(sceNpAsmClientGetNpTitleTokenA);
    INSTALL(sceNpAsmClientCreateResourceContext);
    INSTALL(sceNpAsmClientCreateRequest2);
    INSTALL(sceNpAsmClientDeleteRequest);
    INSTALL(sceNpAsmClientDeleteResourceContext);
    INSTALL(sceNpWebApiCreateRequest);
    INSTALL(sceNpWebApiSendRequest2);
    INSTALL(sceNpWebApiReadData);
    INSTALL(sceHttpCreateRequestWithURL2);
    INSTALL(sceHttpSendRequest);
    INSTALL(sceHttpGetStatusCode);
    INSTALL(sceHttpReadData);
    INSTALL(sceHttpGetResponseContentLength);
    INSTALL(sceHttpAddRequestHeader);
    INSTALL(sceHttpInit);
    logs("=== sign-in hooks installed ===\n");
}
void npfix_stop(void) {
    REMOVE(sceNpPollAsync);
    REMOVE(sceNpAuthPollAsync);
    REMOVE(sceNpAuthGetAuthorizationCodeA);
    REMOVE(sceNpAuthGetAuthorizationCode);
    REMOVE(sceNpCheckNpAvailabilityA);
    REMOVE(sceNpGetState);
    REMOVE(sceNpGetOnlineId);
    REMOVE(sceNpGetNpId);
    REMOVE(sceNpGetAccountIdA);
    REMOVE(sceNpManagerIntGetSigninState);
    REMOVE(sceNpManagerIntGetVshAccessToken);
    REMOVE(sceNpAsmClientGetNpTitleTokenA);
    REMOVE(sceNpAsmClientCreateResourceContext);
    REMOVE(sceNpAsmClientCreateRequest2);
    REMOVE(sceNpAsmClientDeleteRequest);
    REMOVE(sceNpAsmClientDeleteResourceContext);
    REMOVE(sceNpWebApiCreateRequest);
    REMOVE(sceNpWebApiSendRequest2);
    REMOVE(sceNpWebApiReadData);
    REMOVE(sceHttpCreateRequestWithURL2);
    REMOVE(sceHttpSendRequest);
    REMOVE(sceHttpGetStatusCode);
    REMOVE(sceHttpReadData);
    REMOVE(sceHttpGetResponseContentLength);
    REMOVE(sceHttpAddRequestHeader);
    REMOVE(sceHttpInit);
}
