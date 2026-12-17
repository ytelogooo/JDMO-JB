// jdmo_npfix - GoldHEN plugin (v1.15: BOUNDARY FAKE - bypass the whole send)
// Progress recap: v1.12 passed 0x80552907 (signin). v1.13 passed 0x80550006
// SIGNED_OUT. v1.14 still hit 0x8055a286 even with the asm cleanup faked -> proof
// that error is generated deep in the asm-client HTTP block (17 sites, 0x28e00+),
// i.e. the Account-Server-Manager's own network send, which can NEVER succeed
// offline. So we STOP climbing the token ladder.
//
// New approach (fully client-side, no DNS/responder/TLS): the presence/blockingUsers
// requests are built by the bundled libSceNpToolkit2, which checks SendRequest2 with
// `test eax,eax; js error` (>=0 == success) and reads the HTTP status from the 4th
// arg (SceNpWebApiResponseInformationOption*, httpStatus at offset 0). So we hook
// sceNpWebApiSendRequest2 to NOT send: write httpStatus=200 into *pRespInfoOption and
// return 0. And sceNpWebApiReadData -> 0 bytes (empty body). The toolkit then believes
// presence/blocklist succeeded -> game should drop NP-31730 and go online to JDMO.
// Token-chain fakes are kept (harmless; toolkit may still call them). No printf.

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include "webauthn.h"

#include "plugin_common.h"
#include "Common.h"
#include "Detour.h"

attr_public const char *g_pluginName = "jdmo_npfix";
attr_public const char *g_pluginDesc = "NP spoof + signin-state fix";
attr_public const char *g_pluginAuth = "jdmo_npfix";
attr_public uint32_t g_pluginVersion = 0x00000150;

#define FAKE_ONLINE_ID     "JDMOPlayer"   /* default scoreboard name until the user sets their own */
#define NAMEPATH           "/data/jdmo_name.txt"
#define FAKE_ACCOUNT_BASE  0x0001000000000000ULL
#define SCE_NP_STATE_SIGNED_IN 2
#define NP_MGR_SIGNIN_STATE_SIGNED_IN 3   // value libSceNpWebApi requires
#define LOGPATH "/data/jdmo_npfix.log"

static int slen(const char *s){ int n=0; while(s[n]) n++; return n; }
static void logbuf(const char *s,int len){ int fd=open(LOGPATH,O_WRONLY|O_CREAT|O_APPEND,0777); if(fd>=0){write(fd,s,len);close(fd);} }
static void logs(const char *s){ logbuf(s,slen(s)); }
static void loghex(const char *label,uint64_t v){
    char b[96]; int i=0; const char *hx="0123456789abcdef";
    while(*label) b[i++]=*label++; b[i++]=' '; b[i++]='0'; b[i++]='x';
    for(int sh=60; sh>=0; sh-=4) b[i++]=hx[(v>>sh)&0xf]; b[i++]='\n'; logbuf(b,i);
}
static void logcstr(const char *label,const char *s){
    char b[300]; int i=0; while(*label&&i<40) b[i++]=*label++;
    if(s){ int n=0; while(s[n]&&n<240&&i<295) b[i++]=s[n++]; } else { const char*z="(null)"; while(*z)b[i++]=*z++; }
    b[i++]='\n'; logbuf(b,i);
}

#define SCE_NP_ONLINEID_MAX_LENGTH 16
typedef struct SceNpOnlineId { char data[16]; char term; char dummy[3]; } SceNpOnlineId;
typedef struct SceNpId { SceNpOnlineId handle; uint8_t opt[8]; uint8_t reserved[8]; } SceNpId;
typedef uint64_t SceNpAccountId;
static SceNpAccountId fake_acct(int32_t u){ return FAKE_ACCOUNT_BASE | (uint64_t)(uint32_t)u; }

// Runtime online ID (the in-game / scoreboard name). Defaults to the compiled-in
// value; overridden at load from /data/jdmo_name.txt if present. The name file can
// be written by FTP, or from jdpair's web page at http://<console-ip>/name .
static char g_online_id[SCE_NP_ONLINEID_MAX_LENGTH+1] = FAKE_ONLINE_ID;
static int  g_name_is_default = 1;   // cleared once a valid custom name loads from NAMEPATH

// Read /data/jdmo_name.txt (if any), trim surrounding whitespace, keep only the
// characters PSN allows in an online ID (alnum, '-', '_'), clamp to 16 chars.
static void load_online_id(void){
    int fd=open(NAMEPATH,O_RDONLY,0);
    if(fd<0){ logcstr("name: REMINDER - no name set, scoreboard shows default ",g_online_id); return; }
    char raw[64]; int n=(int)read(fd,raw,sizeof(raw)-1); close(fd);
    if(n<=0){ logcstr("name: REMINDER - name file empty, scoreboard shows default ",g_online_id); return; }
    raw[n]='\0';
    int s=0; while(raw[s]==' '||raw[s]=='\t'||raw[s]=='\r'||raw[s]=='\n') s++;
    char out[SCE_NP_ONLINEID_MAX_LENGTH+1]; int o=0;
    for(int i=s; raw[i] && o<SCE_NP_ONLINEID_MAX_LENGTH; i++){
        char c=raw[i];
        if(c==' '||c=='\t'||c=='\r'||c=='\n') break;
        int ok=(c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_';
        if(ok) out[o++]=c;
    }
    out[o]='\0';
    if(o==0){ logcstr("name: REMINDER - no valid chars, scoreboard shows default ",g_online_id); return; }
    memcpy(g_online_id,out,o+1);
    g_name_is_default = 0;
    logcstr("name: using ",g_online_id);
}

static void fill_oid(SceNpOnlineId *o){ if(!o)return; memset(o,0,sizeof(*o)); strncpy(o->data,g_online_id,SCE_NP_ONLINEID_MAX_LENGTH); o->term='\0'; }
typedef int64_t (*gen_t)(int64_t,int64_t,int64_t,int64_t,int64_t,int64_t);

int32_t (*sceNpCheckNpAvailabilityA)(int32_t,int32_t);
int32_t (*sceNpGetState)(int32_t,int32_t*);
int32_t (*sceNpGetOnlineId)(int32_t,SceNpOnlineId*);
int32_t (*sceNpGetNpId)(int32_t,SceNpId*);
int32_t (*sceNpGetAccountIdA)(int32_t,SceNpAccountId*);
int32_t (*sceNpManagerIntGetSigninState)(int32_t,int32_t*);
HOOK_INIT(sceNpCheckNpAvailabilityA); HOOK_INIT(sceNpGetState); HOOK_INIT(sceNpGetOnlineId);
HOOK_INIT(sceNpGetNpId); HOOK_INIT(sceNpGetAccountIdA); HOOK_INIT(sceNpManagerIntGetSigninState);
static void logcap(const char*s,int*cnt){ if(*cnt<40){(*cnt)++; logs(s);} }
int32_t sceNpCheckNpAvailabilityA_hook(int32_t a,int32_t b){ (void)a;(void)b; static int c=0; logcap("CALL CheckNpAvailabilityA -> 0\n",&c); return 0; }
int32_t sceNpGetState_hook(int32_t u,int32_t*s){ (void)u; if(s)*s=SCE_NP_STATE_SIGNED_IN; static int c=0; logcap("CALL GetState -> SIGNED_IN(2)\n",&c); return 0; }
int32_t sceNpGetOnlineId_hook(int32_t u,SceNpOnlineId*p){ (void)u; fill_oid(p); return 0; }
int32_t sceNpGetNpId_hook(int32_t u,SceNpId*p){ (void)u; if(p){memset(p,0,sizeof(*p));fill_oid(&p->handle);} return 0; }
int32_t sceNpGetAccountIdA_hook(int32_t u,SceNpAccountId*p){ if(p)*p=fake_acct(u); return 0; }
// THE fix - force signed-in state (no original call)
int32_t sceNpManagerIntGetSigninState_hook(int32_t userId,int32_t*state){
    (void)userId;
    if(state) *state = NP_MGR_SIGNIN_STATE_SIGNED_IN;
    static int once=0; if(!once){once=1; logs("FAKE GetSigninState -> 3\n");}
    return 0;
}

// ---- Async poll fakes ----
// sceNpCheckNpAvailabilityA etc. are ASYNC: they just start a check and the real
// result (signed-out/unavailable) arrives via sceNpPollAsync(reqId, int* presult).
// We force every poll to "complete + result 0 (success/available)".
int32_t (*sceNpPollAsync)(int32_t,int32_t*);
int32_t (*sceNpAuthPollAsync)(int32_t,int32_t*);
HOOK_INIT(sceNpPollAsync); HOOK_INIT(sceNpAuthPollAsync);
int32_t sceNpPollAsync_hook(int32_t reqId,int32_t*presult){
    (void)reqId; if(presult) *presult=0;
    static int c=0; logcap("FAKE PollAsync -> done, result 0\n",&c);
    return 0; // SCE_OK: operation complete
}
int32_t sceNpAuthPollAsync_hook(int32_t reqId,int32_t*presult){
    (void)reqId; if(presult) *presult=0;
    static int c=0; logcap("FAKE AuthPollAsync -> done, result 0\n",&c);
    return 0;
}

// ---- NP auth-code fake (the WDF login ticket, libSceNpAuth) ----
// sceNpAuthGetAuthorizationCodeA(reqId, param, SceNpAuthorizationCode* pCode, int* pIssuerId)
// The OAuth code is sent to the JDMO server to prove identity. On 9.00 offline it
// can't be obtained for real. We write a dummy code; whether JDMO accepts it is the test.
// Dummy PSN auth code. Irrelevant on the working path: when /data/jdmo_ticket.txt is
// present the session Authorization is overridden with the JDMO ticket (uplaypc_v1),
// so this value is never evaluated. (Confirmed dead ends: forged PSN -> JDMO validates
// the code with Sony -> AUTH_TOKEN_INVALID; web-OAuth for Ubisoft's client -> gated.)
#define FAKE_AUTH_CODE "jdmo_fake_authorization_code_000000000000"
#define AUTH_CODE_BUFSZ 0x80  // SceNpAuthorizationCode = char[128]
int32_t (*sceNpAuthGetAuthorizationCodeA)(int32_t,void*,void*,int32_t*);
int32_t (*sceNpAuthGetAuthorizationCode)(int32_t,void*,void*,int32_t*);
HOOK_INIT(sceNpAuthGetAuthorizationCodeA); HOOK_INIT(sceNpAuthGetAuthorizationCode);
int32_t sceNpAuthGetAuthorizationCodeA_hook(int32_t reqId,void*param,void*pCode,int32_t*pIssuerId){
    (void)reqId;(void)param;
    if(pCode){ memset(pCode,0,AUTH_CODE_BUFSZ); strncpy((char*)pCode,FAKE_AUTH_CODE,AUTH_CODE_BUFSZ-1); }
    if(pIssuerId) *pIssuerId = 1;
    static int c=0; logcap("FAKE GetAuthorizationCodeA -> 0 (dummy code)\n",&c);
    return 0;
}
int32_t sceNpAuthGetAuthorizationCode_hook(int32_t reqId,void*param,void*pCode,int32_t*pIssuerId){
    (void)reqId;(void)param;
    if(pCode){ memset(pCode,0,AUTH_CODE_BUFSZ); strncpy((char*)pCode,FAKE_AUTH_CODE,AUTH_CODE_BUFSZ-1); }
    if(pIssuerId) *pIssuerId = 1;
    static int c=0; logcap("FAKE GetAuthorizationCode -> 0 (dummy code)\n",&c);
    return 0;
}

// ---- NP token chain fakes (defeat 0x80550006 SIGNED_OUT) ----
// Dummy tokens: content is never validated locally (we also fake the consumers),
// it only needs to be a non-empty, null-terminated ASCII string.
#define FAKE_VSH_TOKEN   "jdmo-vsh-0000000000000000000000000000000000000000"
#define FAKE_TITLE_TOKEN "jdmo-title-0000000000000000000000000000000000000000"
#define VSH_TOKEN_BUFSZ  0x108   // confirmed: GetVshAccessToken daemon blob is 264 bytes

int32_t (*sceNpManagerIntGetVshAccessToken)(int32_t,int32_t,void*);
int32_t (*sceNpAsmClientGetNpTitleTokenA)(int32_t,int32_t,void*,int32_t);
int32_t (*sceNpAsmClientCreateResourceContext)(void*,int32_t*);
int32_t (*sceNpAsmClientCreateRequest2)(int32_t,int32_t,int32_t,int32_t);
int32_t (*sceNpAsmClientDeleteRequest)(int32_t);
int32_t (*sceNpAsmClientDeleteResourceContext)(int32_t);
HOOK_INIT(sceNpManagerIntGetVshAccessToken);
HOOK_INIT(sceNpAsmClientGetNpTitleTokenA);
HOOK_INIT(sceNpAsmClientCreateResourceContext);
HOOK_INIT(sceNpAsmClientCreateRequest2);
HOOK_INIT(sceNpAsmClientDeleteRequest);
HOOK_INIT(sceNpAsmClientDeleteResourceContext);

int32_t sceNpManagerIntGetVshAccessToken_hook(int32_t a,int32_t b,void*out){
    (void)a;(void)b;
    if(out){ memset(out,0,VSH_TOKEN_BUFSZ); strncpy((char*)out,FAKE_VSH_TOKEN,VSH_TOKEN_BUFSZ-1); }
    static int once=0; if(!once){once=1; logs("FAKE GetVshAccessToken -> 0\n");}
    return 0;
}
int32_t sceNpAsmClientCreateResourceContext_hook(void*ctx,int32_t*outResId){
    (void)ctx;
    if(outResId) *outResId = 1;
    static int once=0; if(!once){once=1; logs("FAKE AsmCreateResourceContext -> 0\n");}
    return 0;
}
int32_t sceNpAsmClientCreateRequest2_hook(int32_t resId,int32_t b,int32_t c,int32_t d){
    (void)resId;(void)b;(void)c;(void)d;
    static int once=0; if(!once){once=1; logs("FAKE AsmCreateRequest2 -> 1\n");}
    return 1; // dummy request id
}
int32_t sceNpAsmClientGetNpTitleTokenA_hook(int32_t a,int32_t b,void*out,int32_t c){
    (void)a;(void)b;(void)c;
    if(out){ memset(out,0,0x100); strncpy((char*)out,FAKE_TITLE_TOKEN,0xFF); }
    static int once=0; if(!once){once=1; logs("FAKE GetNpTitleTokenA -> 0\n");}
    return 0;
}
// The getter's RETURN == DeleteRequest's return (0xed25). Our dummy reqId makes the
// real DeleteRequest fail (0x8055a286), so fake it -> 0. Same for the resource ctx.
int32_t sceNpAsmClientDeleteRequest_hook(int32_t reqId){
    (void)reqId;
    static int once=0; if(!once){once=1; logs("FAKE AsmDeleteRequest -> 0\n");}
    return 0;
}
int32_t sceNpAsmClientDeleteResourceContext_hook(int32_t resId){
    (void)resId;
    static int once=0; if(!once){once=1; logs("FAKE AsmDeleteResourceContext -> 0\n");}
    return 0;
}

// WebApi boundary fake.
// CreateRequest: log the path (still call original so the request object is valid).
// SendRequest2(reqId, pData, dataSize, pRespInfoOption, ...): DO NOT send. Toolkit2
//   checks `test eax,eax; js err` so >=0 == success. It reads HTTP status from
//   pRespInfoOption->httpStatus (offset 0). So write 200 there and return 0.
// ReadData(reqId, buf, size): return 0 bytes (empty body / EOF).
int64_t (*sceNpWebApiCreateRequest)(int64_t,int64_t,int64_t,int64_t,int64_t,int64_t);
int64_t (*sceNpWebApiSendRequest2)(int64_t,int64_t,int64_t,int64_t,int64_t,int64_t);
int64_t (*sceNpWebApiReadData)(int64_t,void*,uint64_t);
HOOK_INIT(sceNpWebApiCreateRequest); HOOK_INIT(sceNpWebApiSendRequest2); HOOK_INIT(sceNpWebApiReadData);
int64_t sceNpWebApiCreateRequest_hook(int64_t ctx,int64_t ag,int64_t path,int64_t m,int64_t cp,int64_t pr){
    logcstr("CreateRequest path=", (const char*)path);
    int64_t r = HOOK_CONTINUE(sceNpWebApiCreateRequest, gen_t, ctx,ag,path,m,cp,pr);
    loghex("  -> reqId", (uint64_t)r);
    return r;
}
static void try_install_auth(void); // libSceNpAuth loads late; install when it appears
int64_t sceNpWebApiSendRequest2_hook(int64_t reqId,int64_t pData,int64_t dataSize,int64_t pResp,int64_t e,int64_t f){
    (void)e;(void)f;
    try_install_auth();   // runs on the single NP worker thread -> no race
    loghex("FAKE SendRequest2 reqId", (uint64_t)reqId);
    if(pData && dataSize>0) logcstr("  PUT body=", (const char*)pData);
    if(pResp){ *(int32_t*)pResp = 200; }   // SceNpWebApiResponseInformationOption.httpStatus
    return 0; // success, no send
}
int64_t sceNpWebApiReadData_hook(int64_t reqId,void*buf,uint64_t size){
    (void)buf;(void)size;
    loghex("FAKE ReadData reqId", (uint64_t)reqId);
    return 0; // EOF: no body
}

// ---- libSceHttp capture (DIAGNOSTIC: see what the Ubisoft/JDMO login returns) ----
// All passthrough (call original) + logging. We only dump requests whose URL contains
// "ubi" so we don't drown in other HTTP. Captures: URL, POST body we send, HTTP status,
// and the response body the server returns.
static int contains_ci(const char*h,const char*n){
    if(!h||!n) return 0;
    for(const char*p=h;*p;p++){ const char*a=p,*b=n;
        while(*a&&*b){ char ca=*a,cb=*b; if(ca>='A'&&ca<='Z')ca+=32; if(cb>='A'&&cb<='Z')cb+=32; if(ca!=cb)break; a++;b++; }
        if(!*b) return 1; }
    return 0;
}
// Account-layer auth shim: public-ubiservices.ubi.com is a transparent proxy to REAL
// Ubisoft, so every authenticated call there 401s with our forged ticket. We override
// those 401s to 200 + a URL-appropriate body so the game clears the Ubisoft account layer
// and proceeds to JDMO's WDF on jd.ubisoft.com. class: 0=other,1=populations,2=pop/data,
// 3=/v3/profiles,4=/profiles/me. Config /parameters calls stay 200 so they're untouched.
#define UBI_MAX 256
#define BODY_POPS     "{\"populations\":[]}"
#define BODY_PROFILES "{\"profiles\":[]}"   // PSN player, no linked uplay account -> empty list
#define BODY_EMPTY    "{}"
static const char* ubi_body(int cls){ if(cls==1)return BODY_POPS; if(cls==3)return BODY_PROFILES; return BODY_EMPTY; }
// class by HOST + path. public-ubiservices = Ubisoft ACCOUNT layer (real Ubisoft via proxy)
// -> forge its auth 401s. The Just Dance CONTENT host (what paints the JDMO home screen) is a
// DIFFERENT host we have been blind to -> class 5, LOGGED IN FULL, never forged.
// 0=other/CDN 1=populations(forge) 3=/v3/profiles(forge) 4=/profiles/me(forge)
// 5=JD content(log+body) 6=ubi config(log) 7=other ubi auth(forge {}) 8=other ubi(log) 9=session
static int classify_req(const char*url){
    if(!url) return 0;
    if(contains_ci(url,"public-ubiservices")){
        if(contains_ci(url,"/profiles/sessions")) return 9;
        if(contains_ci(url,"/parameters"))        return 6;
        if(contains_ci(url,"/populations"))       return 1;
        if(contains_ci(url,"/v3/profiles"))       return 3;
        if(contains_ci(url,"/profiles/me"))       return 4;
        return 7;
    }
    if(contains_ci(url,"jd.ubisoft")||contains_ci(url,"just-dance")||contains_ci(url,"justdance")||contains_ci(url,"jmcs")) return 5;
    if(contains_ci(url,"ubi")) return 8;
    return 0;
}
static int is_forge_cls(int c){ return c==1||c==3||c==4||c==7; }
static int32_t g_ubi_reqs[UBI_MAX]; static int8_t g_ubi_cls[UBI_MAX]; static int32_t g_ubi_off[UBI_MAX]; static int8_t g_ubi_forge[UBI_MAX]; static int g_ubi_w=0;
static int ubi_idx(int32_t r){ if(r<=0) return -1; for(int i=0;i<UBI_MAX;i++) if(g_ubi_reqs[i]==r) return i; return -1; }
static int is_ubi(int32_t r){ return ubi_idx(r)>=0; }   // "is tracked"
// libSceHttp RECYCLES reqIds after DeleteRequest -> always reset the slot on (re)create,
// otherwise a recycled id keeps stale forge/off and serves an empty body (-> parse loop).
static void mark_ubi(int32_t r,const char*url){ int i=ubi_idx(r); if(i<0){ i=g_ubi_w%UBI_MAX; g_ubi_w++; g_ubi_reqs[i]=r; } g_ubi_cls[i]=(int8_t)classify_req(url); g_ubi_off[i]=0; g_ubi_forge[i]=0; }
static int cls_of(int32_t r){ int i=ubi_idx(r); return i<0?-1:g_ubi_cls[i]; }
static int g_jmcs_hc=0, g_jmcs_bc=0;   // caps so JMCS header/body logging can't flood the file
static void logbody(const char*tag,const char*buf,int n){
    if(n>420) n=420;
    char b[500]; int i=0; while(*tag&&i<40) b[i++]=*tag++;
    for(int k=0;k<n&&i<495;k++){ char c=buf[k]; b[i++]=(c>=32&&c<127)?c:'.'; }
    b[i++]='\n'; logbuf(b,i);
}
static void logbody_full(const char*tag,const char*buf,int n){   // dump a whole body in 400-char chunks
    logs(tag); logs("\n");
    if(n>8192) n=8192;
    int off=0;
    while(off<n){ int c=n-off; if(c>400)c=400; char b[460]; int i=0;
        for(int k=0;k<c;k++){ char ch=buf[off+k]; b[i++]=(ch>=32&&ch<127)?ch:'.'; }
        b[i++]='\n'; logbuf(b,i); off+=c; }
}
// SCE_HTTP_ERROR_BUSY style "would block" return from non-blocking SendRequest (seen repeating)
#define HTTP_BUSY 0x80431082u

// ---- Ubisoft REAL login via a Ubisoft Connect account ----
// The game logs in with a (forged) PSN token -> Ubisoft returns 401. Instead we
// === session POST: FORGE a local 201 so the game goes online =========================
// public-ubiservices.ubi.com is a transparent proxy to REAL Ubisoft, which validates the
// PSN token -> a jailbroken console can never pass it (AUTH_TOKEN_INVALID). But everything
// AFTER the session (WDF, leaderboards) goes to jd.ubisoft.com = JDMO's own server, which
// serves legit users that already hold valid tickets. So we fake the session RESPONSE
// We must SEND the POST for real (JDMO answers 401) so the non-blocking socket completes
// and the SDK's wait loop advances -- a purely local 201 made it time out and retry every
// ~10s. We then OVERRIDE what the game reads: status 401 -> 201, body -> forged session.
// After that the game goes online and its WDF calls hit jd.ubisoft.com (JDMO); we log each
// one + JDMO's status, to learn whether JDMO re-validates the ticket (-> wall) or trusts it.
// [removed] dead debug macros (captured ticket/session/profile/IP) — never referenced
static int heq(const char*a,const char*b){ if(!a||!b)return 0; while(*a&&*b){ char ca=*a,cb=*b; if(ca>='A'&&ca<='Z')ca+=32; if(cb>='A'&&cb<='Z')cb+=32; if(ca!=cb)return 0; a++;b++; } return *a==*b; }

// ======================================================================================
// v1.37 - JDMO Hub ticket injection (the REAL non-PSN path)
// ------------------------------------------------------------------------------------
// Discovery: JDMO's PC (Crack) build never authenticates with PSN or a real Ubisoft
// account. It logs into the JDMO Hub and calls hub-api.c0llydoll.com/auth/v1/get-ticket,
// which mints a "JDMO:<base64>" ticket. The Hub Desktop app feeds that ticket to the game
// as its platform ticket; the game presents it to the UbiServices session endpoint
// (public-ubiservices.ubi.com -> DNS-redirected to JDMO's own proxy), and JDMO's proxy
// exchanges it for a valid session that jmcs-main then accepts. Verified that jmcs-main
// rejects the JDMO ticket directly (401 errorCode 4) -> the exchange MUST happen at the
// UbiServices session layer, exactly where this hook now injects it.
//
// So: we no longer FORGE the session nor inject a dead Ubisoft ticket at jmcs. Instead we
// put the fresh JDMO ticket into the session POST's Authorization (scheme "Ubi_v1 t=") and
// request platformType "uplay" (the proven PC exchange form), then let JDMO's proxy answer
// for real. Its real 201 + session flows straight to the game.
//
// The ticket is read from a file so it can be refreshed WITHOUT recompiling: drop a fresh
// "JDMO:..." string (one line) at /data/jdmo_ticket.txt right before launching the game.
#define JDMO_TICKET_PATH "/data/jdmo_ticket.txt"
#define JDMO_GAME_APPID  "63475868-1e27-45c2-95c4-cfc58c951016"
static char g_jdmo_ticket[2048];
static char g_jdmo_auth[2080];
static int  g_jdmo_ready = 0;
static int  g_jdmo_tried = 0;
// v1.42: the plugin now MINTS the ticket itself in-console (no PC / PowerShell / FTP).
// It reads the long-lived Hub token from /data/jdmo_authtoken.txt, calls
// hub-api.c0llydoll.com/auth/v1/get-ticket over its OWN libSceHttp client each boot, and
// injects the fresh JDMO ticket. Falls back to a manual /data/jdmo_ticket.txt if no token.
#define JDMO_AUTHTOKEN_PATH "/data/jdmo_authtoken.txt"
#define JDMO_TICKET_URL     "https://hub-api.c0llydoll.com/auth/v1/get-ticket"
static char g_hubtoken[512];
static char g_hubauth[544];
// build "uplaypc_v1 t=<ticket>" into g_jdmo_auth from g_jdmo_ticket
static void build_jdmo_auth(void){
    const char* pfx = "uplaypc_v1 t="; int i=0; while(pfx[i]){ g_jdmo_auth[i]=pfx[i]; i++; }
    int j=0; while(g_jdmo_ticket[j] && i < (int)sizeof(g_jdmo_auth)-1){ g_jdmo_auth[i++]=g_jdmo_ticket[j++]; }
    g_jdmo_auth[i] = 0;
}
// exact (case-sensitive) substring search
static const char* find_sub(const char* h,const char* n){
    if(!h||!n) return 0;
    for(const char*p=h;*p;p++){ const char*a=p,*b=n; while(*a&&*b&&*a==*b){a++;b++;} if(!*b) return p; }
    return 0;
}
static void load_jdmo_credentials(void);   // defined after the libSceHttp symbols are in scope
static int32_t g_sess_reqs[32]; static int8_t g_sess_rqlog[32]; static int8_t g_sess_stlog[32]; static int32_t g_sess_off[32]; static int g_sess_n=0;
static int sess_idx(int32_t r){ for(int i=0;i<g_sess_n;i++) if(g_sess_reqs[i]==r) return i; return -1; }
static void mark_sess(int32_t r){ int i=sess_idx(r); if(i<0){ if(g_sess_n>=32) return; i=g_sess_n++; g_sess_reqs[i]=r; } g_sess_rqlog[i]=0; g_sess_stlog[i]=0; g_sess_off[i]=0; }

int32_t (*sceHttpCreateRequestWithURL2)(int32_t,const char*,const char*,uint64_t);
int32_t (*sceHttpSendRequest)(int32_t,const void*,uint64_t);
int32_t (*sceHttpGetStatusCode)(int32_t,int32_t*);
int32_t (*sceHttpReadData)(int32_t,void*,uint64_t);
int32_t (*sceHttpGetResponseContentLength)(int32_t,int32_t*,uint64_t*);
int32_t (*sceHttpAddRequestHeader)(int32_t,const char*,const char*,uint32_t);
HOOK_INIT(sceHttpCreateRequestWithURL2); HOOK_INIT(sceHttpSendRequest);
HOOK_INIT(sceHttpGetStatusCode); HOOK_INIT(sceHttpReadData); HOOK_INIT(sceHttpGetResponseContentLength);
HOOK_INIT(sceHttpAddRequestHeader);

// ---- independent HTTPS client (to mint the ticket ourselves) ------------------------
// v1.43: don't stand up our own net/ssl/http stack -- libSceSsl.sprx would not load by
// name (hssl=0). Instead REUSE the game's HTTP context: hook sceHttpInit to capture the
// ctx id the game creates (its SSL is already set up and trusts Cloudflare), then build
// our own template/connection/request on it. We never term the game's ctx.
int  (*sceHttpInit)(int,int,uint64_t);
int  (*sceHttpCreateTemplate)(int,const char*,int,int);
int  (*sceHttpDeleteTemplate)(int);
int  (*sceHttpCreateConnectionWithURL)(int,const char*,int);
int  (*sceHttpDeleteConnection)(int);
int  (*sceHttpDeleteRequest)(int);
int  (*sceHttpsDisableOption)(int,uint32_t);   // turn off strict cert verify on our template
int  (*sceHttpSetNonblock)(int,int);           // force our template to blocking I/O
int  (*sceHttpsSetSslCallback)(int,void*,void*); // PS4 HTTPS needs an SSL cb to proceed
int32_t (*sceHttpSetRequestContentLength)(int32_t,uint64_t);  // explicit POST body length
int  (*sceRandomGetRandomNumber)(void*,uint64_t);             // CSPRNG for passkey signing
int  (*sceSysmoduleLoadModule)(uint16_t);                     // resolved at runtime (NOT a link import); loads libSceRandom (0x00BA)
// accept-all SSL callback. PS4 invokes it as (libsslCtxId, verifyErr, sslCert[], certNum, userArg)
// and expects a RETURN OF 1 to continue the handshake despite a verify error -- returning 0
// ABORTS it (that was the v1.49 bug: TLS to hub-api failed with 0x8095f006). Mirrors the
// Minter's proven skipSsl callback exactly.
static int jdmo_ssl_cb(int libsslCtxId, unsigned int verifyError, void* const sslCert[], int certNum, void* userArg){
    (void)libsslCtxId;(void)verifyError;(void)sslCert;(void)certNum;(void)userArg; return 1;
}
HOOK_INIT(sceHttpInit);
static int g_game_http_ctx = -1;
int sceHttpInit_hook(int a,int b,uint64_t c){
    int r = (int)HOOK_CONTINUE(sceHttpInit, gen_t, (int64_t)a,(int64_t)b,(int64_t)c,0,0,0);
    if(r>0 && g_game_http_ctx<0){ g_game_http_ctx=r; loghex("captured game http ctx id",(uint64_t)(uint32_t)r); }
    return r;
}
// ============================================================================
// Passkey login -> fresh Hub token. Lets npfix refresh /data/jdmo_authtoken.txt
// itself each boot (via the software passkey the Minter app registered once), so
// the Minter no longer has to be launched before every session. Reuses the same
// game HTTP context + SSL callback as the get-ticket path below.
// ============================================================================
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

// flat JSON string grab: value right after `key` up to the next quote
static int pk_jstr(const char* src, const char* key, char* out, int outsz){
    const char* p = find_sub(src, key); if(!p) return 0; p += strlen(key);
    int o=0; while(*p && *p!='\"' && o<outsz-1) out[o++]=*p++; out[o]=0; return o;
}
// nested grab: find `prefix` first (e.g. "\"rp\":"), then `key` after it (e.g. "\"id\":\"")
static int pk_jstr_after(const char* src, const char* prefix, const char* key, char* out, int outsz){
    const char* p = find_sub(src, prefix); if(!p) return 0; p += strlen(prefix);
    const char* q = find_sub(p, key);      if(!q) return 0; q += strlen(key);
    int o=0; while(*q && *q!='\"' && o<outsz-1) out[o++]=*q++; out[o]=0; return o;
}
// RNG hook the WebAuthn authenticator uses for key generation + ECDSA signing.
// Returns 0 (failure) if the CSPRNG is unavailable or errors, so keygen/signing abort
// instead of ever producing a zero-entropy key.
static int npfix_wa_rng(uint8_t* d, unsigned n){
    if(!sceRandomGetRandomNumber) return 0;
    unsigned off=0;
    while(off<n){ unsigned c=(n-off)>64?64:(n-off); if(sceRandomGetRandomNumber(d+off,c)!=0) return 0; off+=c; }
    return 1;
}
// one request over a ready template; method "GET"/"POST". bearer may be NULL.
// returns HTTP status, body in resp.
static int pk_http(int tmpl, const char* method, const char* url, const char* bearer, const char* body, int blen, char* resp, int rsz){
    int conn = sceHttpCreateConnectionWithURL(tmpl, url, 1);
    int req  = (conn>=0) ? sceHttpCreateRequestWithURL2(conn, method, url, (body&&blen>0)?(uint64_t)blen:0) : -1;
    int status=0;
    if(req>=0){
        if(body&&blen>0) sceHttpAddRequestHeader(req,"Content-Type","application/json",0);
        sceHttpAddRequestHeader(req,"Accept","application/json",0);
        if(bearer && bearer[0]){
            static char authhdr[1400];
            int an = snprintf(authhdr, sizeof(authhdr), "Bearer %s", bearer);
            if(an > 0 && an < (int)sizeof(authhdr)) sceHttpAddRequestHeader(req,"Authorization",authhdr,0);
        }
        if(sceHttpSetRequestContentLength) sceHttpSetRequestContentLength(req,(body&&blen>0)?(uint64_t)blen:0);
        int sr = (body&&blen>0) ? sceHttpSendRequest(req, body, (uint64_t)blen) : sceHttpSendRequest(req, NULL, 0);
        sceHttpGetStatusCode(req, &status);
        if(sr>=0){ int total=0; while(total<rsz-1){ int n=sceHttpReadData(req,resp+total,(uint64_t)(rsz-1-total)); if(n<=0)break; total+=n; } resp[total]=0; }
        else resp[0]=0;
    }
    if(req>=0) sceHttpDeleteRequest(req);
    if(conn>=0) sceHttpDeleteConnection(conn);
    return status;
}
// First-boot bootstrap: if no passkey is stored yet but a Hub token is present, register a
// software passkey (keypair generated on-console) so every later boot can self-login. No-op
// once a passkey exists, or when no token is present. Replaces the Minter app's one-time step.
static void jdmo_passkey_bootstrap(void){
    if(g_game_http_ctx < 0) return;
    // already registered? (both key files present -> nothing to do)
    { int fd=open(JDMO_PK_PATH,O_RDONLY,0); if(fd>=0){ close(fd);
        int f2=open(JDMO_CRED_PATH,O_RDONLY,0); if(f2>=0){ close(f2); return; } } }
    // need the user's Hub token as the bearer to authorize registration
    char bearer[1200]={0};
    { int fd=open(JDMO_AUTHTOKEN_PATH,O_RDONLY,0);
      if(fd<0){ logs("passkey: no passkey + no token -> put Hub token in /data/jdmo_authtoken.txt\n"); return; }
      int n=read(fd,bearer,sizeof(bearer)-1); close(fd);
      if(n<=0){ logs("passkey: token file empty -> cannot register\n"); return; }
      bearer[n]=0;
      while(n>0){ char c=bearer[n-1]; if(c=='\n'||c=='\r'||c==' '||c=='\t') bearer[--n]=0; else break; }
    }
    if(!sceHttpCreateTemplate||!sceHttpCreateConnectionWithURL||!sceHttpCreateRequestWithURL2||
       !sceHttpAddRequestHeader||!sceHttpSendRequest||!sceHttpGetStatusCode||!sceHttpReadData){ logs("passkey: http symbols missing (register)\n"); return; }
    int tmpl = sceHttpCreateTemplate(g_game_http_ctx, "jdmo_npfix/1.0", 2, 1);
    if(tmpl<0){ logs("passkey: reg template failed\n"); return; }
    if(sceHttpSetNonblock)     sceHttpSetNonblock(tmpl, 0);
    if(sceHttpsDisableOption)  sceHttpsDisableOption(tmpl, 0x3D);
    if(sceHttpsSetSslCallback) sceHttpsSetSslCallback(tmpl, (void*)jdmo_ssl_cb, 0);

    static char resp[16384];
    int st = pk_http(tmpl, "POST", JDMO_REG_START, bearer, NULL, 0, resp, sizeof(resp));
    loghex("passkey: register/start status", (uint64_t)(uint32_t)st);
    if(st==200){
        char challengeId[128]={0}, challenge[256]={0}, rpId[128]={0}, uh[256]={0};
        pk_jstr(resp, "\"challengeId\":\"", challengeId, sizeof(challengeId));
        pk_jstr(resp, "\"challenge\":\"",   challenge,   sizeof(challenge));
        if(!pk_jstr_after(resp, "\"rp\":", "\"id\":\"", rpId, sizeof(rpId))){ const char* d=JDMO_RPID_DEFAULT; int i=0; while(d[i]){rpId[i]=d[i];i++;} rpId[i]=0; }
        pk_jstr_after(resp, "\"user\":", "\"id\":\"", uh, sizeof(uh));   // user handle (base64url)
        if(challengeId[0] && challenge[0]){
            uint8_t priv[32], pub[64], cred[32];
            if(wa_keygen(priv, pub, cred)){
                static char respjson[4096];
                int rl = wa_registration_response(challenge, JDMO_ORIGIN_URL, rpId, pub, cred, 32, respjson, sizeof(respjson));
                if(rl>0){
                    static char reqbody[6144];
                    int bl = snprintf(reqbody, sizeof(reqbody), "{\"challengeId\":\"%s\",\"response\":%s,\"name\":\"PS4 (jdmo_npfix)\"}", challengeId, respjson);
                    if(bl < 0 || bl >= (int)sizeof(reqbody)){
                        logs("passkey: register body too large -> abort\n");
                    } else {
                        st = pk_http(tmpl, "POST", JDMO_REG_FIN, bearer, reqbody, bl, resp, sizeof(resp));
                        loghex("passkey: register/finish status", (uint64_t)(uint32_t)st);
                        if(st==200){
                            int ok=1;
                            { int fd=open(JDMO_PK_PATH,O_WRONLY|O_CREAT|O_TRUNC,0600);  if(fd>=0){ if(write(fd,priv,32)!=32) ok=0; close(fd); } else ok=0; }
                            { int fd=open(JDMO_CRED_PATH,O_WRONLY|O_CREAT|O_TRUNC,0600); if(fd>=0){ if(write(fd,cred,32)!=32) ok=0; close(fd); } else ok=0; }
                            if(uh[0]){ int fd=open(JDMO_UH_PATH,O_WRONLY|O_CREAT|O_TRUNC,0600); if(fd>=0){ write(fd,uh,strlen(uh)); close(fd); } }
                            logs(ok ? "passkey: registered + stored on this console\n" : "passkey: registered but key store FAILED\n");
                        }
                    }
                } else logs("passkey: reg response build failed\n");
            } else logs("passkey: keygen failed\n");
        } else logs("passkey: register/start parse failed\n");
    }
    if(sceHttpDeleteTemplate) sceHttpDeleteTemplate(tmpl);
}

// If a passkey is registered, log in and write a fresh token to JDMO_AUTHTOKEN_PATH.
// No-op (leaves the existing token file untouched) when no passkey exists.
static void jdmo_passkey_refresh(void){
    if(g_game_http_ctx < 0) return;
    uint8_t priv[32], cred[32]; char uh[256]={0};
    { int fd=open(JDMO_PK_PATH,O_RDONLY,0); if(fd<0){ logs("passkey: none registered -> using existing token\n"); return; } int n=read(fd,priv,32); close(fd); if(n!=32){ logs("passkey: pk short\n"); return; } }
    { int fd=open(JDMO_CRED_PATH,O_RDONLY,0); if(fd<0){ logs("passkey: no cred\n"); return; } int n=read(fd,cred,32); close(fd); if(n!=32){ logs("passkey: cred short\n"); return; } }
    { int fd=open(JDMO_UH_PATH,O_RDONLY,0); if(fd>=0){ int n=read(fd,uh,sizeof(uh)-1); close(fd); if(n>0)uh[n]=0; } }
    if(!sceHttpCreateTemplate||!sceHttpCreateConnectionWithURL||!sceHttpCreateRequestWithURL2||
       !sceHttpAddRequestHeader||!sceHttpSendRequest||!sceHttpGetStatusCode||!sceHttpReadData){ logs("passkey: http symbols missing\n"); return; }
    int tmpl = sceHttpCreateTemplate(g_game_http_ctx, "jdmo_npfix/1.0", 2 /*HTTP_1_1*/, 1);
    if(tmpl<0){ logs("passkey: template create failed\n"); return; }
    if(sceHttpSetNonblock)    sceHttpSetNonblock(tmpl, 0);
    if(sceHttpsDisableOption) sceHttpsDisableOption(tmpl, 0x3D);
    if(sceHttpsSetSslCallback) sceHttpsSetSslCallback(tmpl, (void*)jdmo_ssl_cb, 0);

    static char resp[16384];
    int st = pk_http(tmpl, "POST", JDMO_LOGIN_START, NULL, NULL, 0, resp, sizeof(resp));
    loghex("passkey: login/start status", (uint64_t)(uint32_t)st);
    if(st==200){
        char challengeId[128]={0}, challenge[256]={0}, rpId[128]={0};
        pk_jstr(resp, "\"challengeId\":\"", challengeId, sizeof(challengeId));
        pk_jstr(resp, "\"challenge\":\"",   challenge,   sizeof(challenge));
        if(!pk_jstr(resp, "\"rpId\":\"", rpId, sizeof(rpId))){ const char* d=JDMO_RPID_DEFAULT; int i=0; while(d[i]){rpId[i]=d[i];i++;} rpId[i]=0; }
        if(challengeId[0] && challenge[0]){
            static char respjson[4096];
            int rl = wa_assertion_response(challenge, JDMO_ORIGIN_URL, rpId, priv, cred, 32, uh[0]?uh:(const char*)0, respjson, sizeof(respjson));
            if(rl>0){
                static char reqbody[6144];
                int bl = snprintf(reqbody, sizeof(reqbody), "{\"challengeId\":\"%s\",\"response\":%s,\"isTauri\":false}", challengeId, respjson);
                if(bl < 0 || bl >= (int)sizeof(reqbody)){
                    logs("passkey: login body too large -> abort\n");  // never send a length past the buffer
                } else {
                    st = pk_http(tmpl, "POST", JDMO_LOGIN_FIN, NULL, reqbody, bl, resp, sizeof(resp));
                    loghex("passkey: login/finish status", (uint64_t)(uint32_t)st);
                    if(st==200){
                        char token[1200]={0};
                        if(pk_jstr(resp, "\"token\":\"", token, sizeof(token))){
                            int fd=open(JDMO_AUTHTOKEN_PATH, O_WRONLY|O_CREAT|O_TRUNC, 0777);
                            if(fd>=0){ write(fd, token, strlen(token)); close(fd); logs("passkey: fresh token written\n"); }
                            else logs("passkey: token write failed\n");
                        } else logs("passkey: no token in login response\n");
                    }
                }
            } else logs("passkey: assertion build failed\n");
        } else logs("passkey: login/start parse failed\n");
    }
    if(sceHttpDeleteTemplate) sceHttpDeleteTemplate(tmpl);
}

// Our get-ticket request classifies as "other" (host hub-api.c0llydoll.com matches no
// forge/inject rule), so it passes through the hooks untouched -- no guard needed.
static int jdmo_fetch_ticket(void){
    if(g_game_http_ctx < 0){ logs("JDMO fetch: game HTTP ctx not captured yet -> cannot mint (use ticket file)\n"); return 0; }
    jdmo_passkey_bootstrap();  // first boot: register a passkey from the manual token (no-op if already registered / no token)
    jdmo_passkey_refresh();    // refresh the Hub token via the stored passkey (no-op if none registered)
    int fd = open(JDMO_AUTHTOKEN_PATH, O_RDONLY, 0);
    if(fd < 0){ logs("JDMO authtoken MISSING: " JDMO_AUTHTOKEN_PATH "\n"); return 0; }
    int tn = read(fd, g_hubtoken, (int)sizeof(g_hubtoken)-1); close(fd);
    if(tn <= 0){ logs("JDMO authtoken EMPTY\n"); return 0; }
    while(tn>0){ char c=g_hubtoken[tn-1]; if(c=='\n'||c=='\r'||c==' '||c=='\t') tn--; else break; }
    g_hubtoken[tn]=0;
    { const char* pfx="Bearer "; int i=0; while(pfx[i]){g_hubauth[i]=pfx[i];i++;}
      int j=0; while(g_hubtoken[j] && i<(int)sizeof(g_hubauth)-1){g_hubauth[i++]=g_hubtoken[j++];} g_hubauth[i]=0; }
    if(!sceHttpCreateTemplate||!sceHttpCreateConnectionWithURL||!sceHttpCreateRequestWithURL2||
       !sceHttpAddRequestHeader||!sceHttpSendRequest||!sceHttpGetStatusCode||!sceHttpReadData){ logs("JDMO fetch: http symbols missing\n"); return 0; }
    int tmpl = sceHttpCreateTemplate(g_game_http_ctx, "jdmo_npfix/1.0", 2 /*HTTP_1_1*/, 1);
    if(tmpl>=0){
        if(sceHttpSetNonblock){ int b=sceHttpSetNonblock(tmpl, 0); loghex("JDMO fetch: setNonblock(0) ret",(uint64_t)(uint32_t)b); }   // blocking
        if(sceHttpsDisableOption){ int d=sceHttpsDisableOption(tmpl, 0x3D); loghex("JDMO fetch: httpsDisableOption ret",(uint64_t)(uint32_t)d); }
        if(sceHttpsSetSslCallback){ int s=sceHttpsSetSslCallback(tmpl, (void*)jdmo_ssl_cb, 0); loghex("JDMO fetch: setSslCallback ret",(uint64_t)(uint32_t)s); }
    }
    int conn = (tmpl>=0) ? sceHttpCreateConnectionWithURL(tmpl, JDMO_TICKET_URL, 1) : -1;
    int req  = (conn>=0) ? sceHttpCreateRequestWithURL2(conn, "GET", JDMO_TICKET_URL, 0) : -1;
    loghex("JDMO fetch: tmpl",(uint64_t)(uint32_t)tmpl); loghex("JDMO fetch: conn",(uint64_t)(uint32_t)conn); loghex("JDMO fetch: req",(uint64_t)(uint32_t)req);
    int ok = 0;
    if(req >= 0){
        sceHttpAddRequestHeader(req, "Authorization", g_hubauth, 0 /*OVERWRITE*/);
        sceHttpAddRequestHeader(req, "Accept", "application/json", 0);
        int sr = sceHttpSendRequest(req, NULL, 0);
        int status = 0; sceHttpGetStatusCode(req, &status);
        loghex("JDMO fetch: send ret",(uint64_t)(uint32_t)sr);
        loghex("JDMO fetch: get-ticket HTTP status", (uint64_t)(uint32_t)status);
        if(sr >= 0 && status == 200){
            char resp[4096]; int total = 0;
            for(;;){ int n = sceHttpReadData(req, resp+total, (uint64_t)(sizeof(resp)-1-total));
                     if(n <= 0) break; total += n; if(total >= (int)sizeof(resp)-1) break; }
            resp[total] = 0;
            const char* t = find_sub(resp, "\"ticket\":\"");
            if(t){ t += 10; int k=0; while(t[k] && t[k] != '\"' && k < (int)sizeof(g_jdmo_ticket)-1){ g_jdmo_ticket[k]=t[k]; k++; }
                   g_jdmo_ticket[k]=0; build_jdmo_auth(); g_jdmo_ready=1; ok=1;
                   loghex("JDMO fetch: ticket minted OK, len",(uint64_t)(uint32_t)k);
                   logbody("  JDMO ticket head=", g_jdmo_ticket, k>48?48:k); }
            else logs("JDMO fetch: no \"ticket\" field in response (token expired? re-grab it)\n");
        } else logs("JDMO fetch: get-ticket not 200 (token likely expired -> re-grab authtoken)\n");
    } else logs("JDMO fetch: request/connection create failed\n");
    if(req  >= 0) sceHttpDeleteRequest(req);
    if(conn >= 0) sceHttpDeleteConnection(conn);
    if(tmpl >= 0) sceHttpDeleteTemplate(tmpl);
    return ok;
}
static void load_jdmo_credentials(void){
    if(g_jdmo_tried) return; g_jdmo_tried = 1;
    if(jdmo_fetch_ticket()){ logs("JDMO: ticket minted in-console from Hub token\n"); return; }
    // fallback: manually-placed ticket file
    int fd = open(JDMO_TICKET_PATH, O_RDONLY, 0);
    if(fd < 0){ logs("JDMO: no token fetch and no " JDMO_TICKET_PATH " -> session NOT injected\n"); return; }
    int n = read(fd, g_jdmo_ticket, (int)sizeof(g_jdmo_ticket)-1); close(fd);
    if(n <= 0){ logs("JDMO ticket file EMPTY\n"); return; }
    while(n>0){ char c=g_jdmo_ticket[n-1]; if(c=='\n'||c=='\r'||c==' '||c=='\t') n--; else break; }
    g_jdmo_ticket[n]=0; build_jdmo_auth(); g_jdmo_ready=1;
    loghex("JDMO ticket loaded from file, len",(uint64_t)(uint32_t)n);
}

// Log the session request headers (so we see the native app id / auth type JDMO gets),
// but pass every header through UNTOUCHED.
int32_t sceHttpAddRequestHeader_hook(int32_t reqId,const char*name,const char*value,uint32_t mode){
    const char* nv = value;
    if(sess_idx(reqId)>=0 && name){                       // SESSION POST -> inject the JDMO ticket
        if(heq(name,"Authorization")){
            logcstr("  SESSION hdr Authorization (orig)=", value?value:"?");
            if(g_jdmo_ready){ nv = g_jdmo_auth; logs("  SESSION Authorization -> JDMO ticket (injected)\n"); }
        } else if(heq(name,"Ubi-RequestedPlatformType")){
            logcstr("  SESSION hdr platform (orig)=", value?value:"?");
            if(g_jdmo_ready){ nv = "uplay"; logs("  SESSION platform -> uplay (injected)\n"); }
        } else if(heq(name,"Ubi-AppId")){
            logcstr("  SESSION hdr Ubi-AppId=", value?value:"?");
        }
    } else if(cls_of(reqId)==5 && name){                  // JMCS: log only (game now holds a REAL session)
        if(g_jmcs_hc<60){ g_jmcs_hc++; logcstr("  JMCS hdr ", name); if(value) logcstr("       val= ", value); }
    }
    return (int32_t)HOOK_CONTINUE(sceHttpAddRequestHeader, gen_t, (int64_t)reqId,(int64_t)name,(int64_t)nv,(int64_t)mode,0,0);
}
int32_t sceHttpCreateRequestWithURL2_hook(int32_t connId,const char*method,const char*url,uint64_t clen){
    int is_sess = (url && contains_ci(url,"public-ubiservices") && contains_ci(url,"/profiles/sessions")
                   && method && (method[0]=='P'||method[0]=='p'));
    int32_t r = (int32_t)HOOK_CONTINUE(sceHttpCreateRequestWithURL2, gen_t, (int64_t)connId,(int64_t)method,(int64_t)url,(int64_t)clen,0,0);
    if(url && r>0){                                   // log EVERY host now (content host was invisible)
        mark_ubi(r,url);
        if(is_sess){ load_jdmo_credentials(); mark_sess(r); loghex("HTTP ** SESSION POST (injecting JDMO ticket) reqId",(uint64_t)(uint32_t)r); logcstr("  SESSION url=", url); }
        else { logcstr(cls_of(r)==5?"HTTP JD-CONTENT ":"HTTP req ", method?method:"?"); logcstr("  url=", url); }
    }
    return r;
}
int32_t sceHttpSendRequest_hook(int32_t reqId,const void*postData,uint64_t size){
    int si = sess_idx(reqId);
    if(si>=0 && !g_sess_rqlog[si]){ g_sess_rqlog[si]=1;   // session: SEND for real so the
        loghex("  SESSION req body len",(uint64_t)size); // socket completes & the non-blocking
        if(postData && size>0) logbody("  SESSION req body=", (const char*)postData, (int)(size>512?512:size));
        logs("SESSION -> real send; JDMO proxy reply passed through (not forged)\n");
    }
    if(si<0 && cls_of(reqId)==5 && postData && size>0 && g_jmcs_bc<1){   // dump FULL JDMO JMCS request body once
        g_jmcs_bc++; logbody_full("  JMCS req body (FULL):", (const char*)postData, (int)size);
    }
    int32_t r = (int32_t)HOOK_CONTINUE(sceHttpSendRequest, gen_t, (int64_t)reqId,(int64_t)postData,(int64_t)size,0,0,0);
    if(si<0 && is_ubi(reqId) && (uint32_t)r!=HTTP_BUSY) loghex("HTTP ubi SendRequest done ret",(uint64_t)(uint32_t)r);
    return r;
}
int32_t sceHttpGetStatusCode_hook(int32_t reqId,int32_t*statusCode){
    int si = sess_idx(reqId);
    int32_t r = (int32_t)HOOK_CONTINUE(sceHttpGetStatusCode, gen_t, (int64_t)reqId,(int64_t)statusCode,0,0,0,0);
    if(si>=0){
        if(r==0 && statusCode){                       // real reply arrived -> LOG, pass through unchanged
            if(!g_sess_stlog[si]){ g_sess_stlog[si]=1; loghex("SESSION real JDMO proxy status (201=OK, 401=ticket rejected)",(uint64_t)(uint32_t)*statusCode); }
        }
        return r;
    }
    int ui = ubi_idx(reqId);
    if(ui>=0 && r==0 && statusCode){
        int c=g_ubi_cls[ui];
        if(is_forge_cls(c) && (*statusCode==401 || *statusCode==403)){   // account-layer auth -> forge
            if(!g_ubi_forge[ui]){ g_ubi_forge[ui]=1; loghex("UBI auth 401->forging 200, cls",(uint64_t)(uint32_t)c); }
            *statusCode = 200;
        } else loghex(c==5?"HTTP JD-CONTENT STATUS":"HTTP STATUS",(uint64_t)(uint32_t)*statusCode);
    }
    return r;
}
int32_t sceHttpGetResponseContentLength_hook(int32_t reqId,int32_t*result,uint64_t*contentLength){
    int ui = ubi_idx(reqId);                              // session: no longer forged -> real length passes through
    if(ui>=0 && g_ubi_forge[ui]){ const char*b=ubi_body(g_ubi_cls[ui]); if(result)*result=0; if(contentLength)*contentLength=(uint64_t)slen(b); return 0; }
    return (int32_t)HOOK_CONTINUE(sceHttpGetResponseContentLength, gen_t, (int64_t)reqId,(int64_t)result,(int64_t)contentLength,0,0,0);
}
int32_t sceHttpReadData_hook(int32_t reqId,void*data,uint64_t size){
    int si = sess_idx(reqId);
    if(si>=0){                                       // session: pass REAL JDMO proxy body through + log it
        int32_t n = (int32_t)HOOK_CONTINUE(sceHttpReadData, gen_t, (int64_t)reqId,(int64_t)data,(int64_t)size,0,0,0);
        if(n>0 && data){ logbody_full("SESSION real JDMO proxy body:", (const char*)data, n); }
        return n;
    }
    int ui = ubi_idx(reqId);
    if(ui>=0 && g_ubi_forge[ui]){                     // serve the forged account-layer body
        const char*b=ubi_body(g_ubi_cls[ui]); int total=slen(b); int off=g_ubi_off[ui]; int rem=total-off; if(rem<=0) return 0;
        int cp=(int)size; if(cp>rem)cp=rem; if(data&&cp>0){ memcpy(data,b+off,cp); g_ubi_off[ui]=off+cp; }
        if(off==0) loghex("UBI forged body served, cls",(uint64_t)(uint32_t)g_ubi_cls[ui]);
        return cp;
    }
    int32_t n = (int32_t)HOOK_CONTINUE(sceHttpReadData, gen_t, (int64_t)reqId,(int64_t)data,(int64_t)size,0,0,0);
    if(n>0 && data){ int c=cls_of(reqId); if(c==5) logbody("JD-CONTENT BODY=", (const char*)data, n); else if(c>=1) logbody("HTTP ubi BODY=", (const char*)data, n); }
    return n;
}

#define INSTALL(fn) do { if(fn){ Detour_Construct(&(Detour_##fn),DetourMode_x64); Detour_DetourFunction(&(Detour_##fn),(uint64_t)(fn),(void*)(&(fn##_hook))); logs("  hooked " #fn "\n"); } else logs("  unresolved " #fn "\n"); } while(0)
#define REMOVE(fn) do { if(fn) Detour_Destroy(&(Detour_##fn)); } while(0)
static void rslv(int h,const char*name,void*out){ void**pp=(void**)out; *pp=NULL; if(h>0) sys_dynlib_dlsym(h,name,pp); loghex(name,(uint64_t)*pp); }

// Install the libSceNpAuth hooks once the module is loaded (it loads after plugin_load).
static int g_auth_state = 0; // 0=pending, 1=done
static void try_install_auth(void){
    if(g_auth_state) return;
    int h=0;
    int r = sys_dynlib_load_prx("libSceNpAuth.sprx",&h);
    if(r!=0 || h<=0) return;      // not loadable yet; retry on next call
    g_auth_state = 1;             // single NP thread -> safe to claim
    logs("libSceNpAuth present -> installing auth hooks\n");
    loghex("hauth",(uint64_t)(uint32_t)h);
    rslv(h,"sceNpAuthGetAuthorizationCodeA",&sceNpAuthGetAuthorizationCodeA);
    rslv(h,"sceNpAuthGetAuthorizationCode",&sceNpAuthGetAuthorizationCode);
    rslv(h,"sceNpAuthPollAsync",&sceNpAuthPollAsync);
    INSTALL(sceNpAuthGetAuthorizationCodeA);
    INSTALL(sceNpAuthGetAuthorizationCode);
    INSTALL(sceNpAuthPollAsync);
}

int32_t attr_public plugin_load(int32_t argc, const char *argv[]){
    (void)argc;(void)argv;
    logs("=== jdmo_npfix v1.50 (self-register+refresh passkey; TLS cb + RNG fixes) ===\n");
    load_online_id();
    int hmgr=0,hweb=0,hhttp=0;
    sys_dynlib_load_prx("libSceNpManager.sprx",&hmgr);
    sys_dynlib_load_prx("libSceNpWebApi.sprx",&hweb);
    sys_dynlib_load_prx("libSceHttp.sprx",&hhttp);
    loghex("hmgr",(uint64_t)(uint32_t)hmgr); loghex("hweb",(uint64_t)(uint32_t)hweb); loghex("hhttp",(uint64_t)(uint32_t)hhttp);
    rslv(hhttp,"sceHttpCreateRequestWithURL2",&sceHttpCreateRequestWithURL2);
    rslv(hhttp,"sceHttpSendRequest",&sceHttpSendRequest);
    rslv(hhttp,"sceHttpGetStatusCode",&sceHttpGetStatusCode);
    rslv(hhttp,"sceHttpReadData",&sceHttpReadData);
    rslv(hhttp,"sceHttpGetResponseContentLength",&sceHttpGetResponseContentLength);
    rslv(hhttp,"sceHttpAddRequestHeader",&sceHttpAddRequestHeader);
    rslv(hhttp,"sceHttpInit",&sceHttpInit);
    rslv(hhttp,"sceHttpCreateTemplate",&sceHttpCreateTemplate);
    rslv(hhttp,"sceHttpDeleteTemplate",&sceHttpDeleteTemplate);
    rslv(hhttp,"sceHttpCreateConnectionWithURL",&sceHttpCreateConnectionWithURL);
    rslv(hhttp,"sceHttpDeleteConnection",&sceHttpDeleteConnection);
    rslv(hhttp,"sceHttpDeleteRequest",&sceHttpDeleteRequest);
    rslv(hhttp,"sceHttpsDisableOption",&sceHttpsDisableOption);
    rslv(hhttp,"sceHttpSetNonblock",&sceHttpSetNonblock);
    rslv(hhttp,"sceHttpsSetSslCallback",&sceHttpsSetSslCallback);
    rslv(hhttp,"sceHttpSetRequestContentLength",&sceHttpSetRequestContentLength);
    int hsm=0; sys_dynlib_load_prx("libSceSysmodule.sprx",&hsm);
    rslv(hsm,"sceSysmoduleLoadModule",&sceSysmoduleLoadModule);
    if(sceSysmoduleLoadModule){ int rmod=sceSysmoduleLoadModule(0x00BA /*ORBIS_SYSMODULE_RANDOM*/); loghex("sysmodule RANDOM ret",(uint64_t)(uint32_t)rmod); }
    int hrand=0; sys_dynlib_load_prx("libSceRandom.sprx",&hrand);
    loghex("hrand",(uint64_t)(uint32_t)hrand);
    rslv(hrand,"sceRandomGetRandomNumber",&sceRandomGetRandomNumber);
    wa_set_rng(npfix_wa_rng);   // arm the WebAuthn authenticator's RNG
    rslv(hmgr,"sceNpPollAsync",&sceNpPollAsync);
    rslv(hmgr,"sceNpCheckNpAvailabilityA",&sceNpCheckNpAvailabilityA);
    rslv(hmgr,"sceNpGetState",&sceNpGetState);
    rslv(hmgr,"sceNpGetOnlineId",&sceNpGetOnlineId);
    rslv(hmgr,"sceNpGetNpId",&sceNpGetNpId);
    rslv(hmgr,"sceNpGetAccountIdA",&sceNpGetAccountIdA);
    rslv(hmgr,"sceNpManagerIntGetSigninState",&sceNpManagerIntGetSigninState);
    rslv(hmgr,"sceNpManagerIntGetVshAccessToken",&sceNpManagerIntGetVshAccessToken);
    rslv(hmgr,"sceNpAsmClientGetNpTitleTokenA",&sceNpAsmClientGetNpTitleTokenA);
    rslv(hmgr,"sceNpAsmClientCreateResourceContext",&sceNpAsmClientCreateResourceContext);
    rslv(hmgr,"sceNpAsmClientCreateRequest2",&sceNpAsmClientCreateRequest2);
    rslv(hmgr,"sceNpAsmClientDeleteRequest",&sceNpAsmClientDeleteRequest);
    rslv(hmgr,"sceNpAsmClientDeleteResourceContext",&sceNpAsmClientDeleteResourceContext);
    rslv(hweb,"sceNpWebApiCreateRequest",&sceNpWebApiCreateRequest);
    rslv(hweb,"sceNpWebApiSendRequest2",&sceNpWebApiSendRequest2);
    rslv(hweb,"sceNpWebApiReadData",&sceNpWebApiReadData);
    INSTALL(sceNpPollAsync);   // sceNpAuth* installed lazily by try_install_auth()
    INSTALL(sceNpCheckNpAvailabilityA); INSTALL(sceNpGetState); INSTALL(sceNpGetOnlineId);
    INSTALL(sceNpGetNpId); INSTALL(sceNpGetAccountIdA); INSTALL(sceNpManagerIntGetSigninState);
    INSTALL(sceNpManagerIntGetVshAccessToken); INSTALL(sceNpAsmClientGetNpTitleTokenA);
    INSTALL(sceNpAsmClientCreateResourceContext); INSTALL(sceNpAsmClientCreateRequest2);
    INSTALL(sceNpAsmClientDeleteRequest); INSTALL(sceNpAsmClientDeleteResourceContext);
    INSTALL(sceNpWebApiCreateRequest); INSTALL(sceNpWebApiSendRequest2); INSTALL(sceNpWebApiReadData);
    INSTALL(sceHttpCreateRequestWithURL2); INSTALL(sceHttpSendRequest);
    INSTALL(sceHttpGetStatusCode); INSTALL(sceHttpReadData); INSTALL(sceHttpGetResponseContentLength);
    INSTALL(sceHttpAddRequestHeader); INSTALL(sceHttpInit);
    logs("=== plugin_load done ===\n");
    return 0;
}
int32_t attr_public plugin_unload(int32_t argc, const char *argv[]){
    (void)argc;(void)argv;
    REMOVE(sceNpPollAsync); REMOVE(sceNpAuthPollAsync);
    REMOVE(sceNpAuthGetAuthorizationCodeA); REMOVE(sceNpAuthGetAuthorizationCode);
    REMOVE(sceNpCheckNpAvailabilityA); REMOVE(sceNpGetState); REMOVE(sceNpGetOnlineId);
    REMOVE(sceNpGetNpId); REMOVE(sceNpGetAccountIdA); REMOVE(sceNpManagerIntGetSigninState);
    REMOVE(sceNpManagerIntGetVshAccessToken); REMOVE(sceNpAsmClientGetNpTitleTokenA);
    REMOVE(sceNpAsmClientCreateResourceContext); REMOVE(sceNpAsmClientCreateRequest2);
    REMOVE(sceNpAsmClientDeleteRequest); REMOVE(sceNpAsmClientDeleteResourceContext);
    REMOVE(sceNpWebApiCreateRequest); REMOVE(sceNpWebApiSendRequest2); REMOVE(sceNpWebApiReadData);
    REMOVE(sceHttpCreateRequestWithURL2); REMOVE(sceHttpSendRequest);
    REMOVE(sceHttpGetStatusCode); REMOVE(sceHttpReadData); REMOVE(sceHttpGetResponseContentLength);
    REMOVE(sceHttpAddRequestHeader); REMOVE(sceHttpInit);
    return 0;
}
s32 attr_public module_start(s64 argc, const void *args){ (void)argc;(void)args; return 0; }
s32 attr_public module_stop(s64 argc, const void *args){ (void)argc;(void)args; return 0; }
