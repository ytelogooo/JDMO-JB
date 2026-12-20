/*
 * Phone pairing part of JDMO-JB (see plugin/plugin.c): lets the official Just Dance
 * Controller app pair with Just Dance 2021 running on JDMO.
 *
 * The phone app looks up prod.just-dance.com and asks it for the console's pairing info.
 * jdpair answers that on the local network:
 *   :53   DNS   prod.just-dance.com -> this console; other names are forwarded (LAN clients only)
 *   :443  HTTPS presents a certificate the phone trusts and relays the pairing request to JDMO
 *               over a verified TLS connection, pointing the reply at this console
 *   :80   HTTP  setup page: certificate download and in-game name form
 *
 * The certificate authority is generated on the console the first time the plugin runs. It is
 * limited to just-dance.com and its private key never leaves /data.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "plugin_common.h"
#include "GoldHEN.h"
#include "jdmo_jb.h"
#include <orbis/Random.h>
#include <orbis/Sysmodule.h>

#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/rsa.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "mbedtls/asn1.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"
#include "mbedtls/error.h"

#include "ca_bundle.h"
#include "logo_png.h"
#define REDIRECT_HOST    "prod.just-dance.com"
#define ALT_HOST         "public-ubiservices.ubi.com"
#define JMCS_UPSTREAM    "jmcs-main.c0llydoll.com"
#define JMCS_PORT        443
#define DNS_UPSTREAM     "1.1.1.1"
#define DNS_PORT         53
#define HTTPS_PORT       443
#define HTTP_PORT        80
#define LOGPATH          "/data/jdpair.log"
#define PAIRING_OFF_PATH "/data/jdmo_nopair"

#define CA_CERT_PATH    "/data/jdpair_ca.pem"
#define CA_KEY_PATH     "/data/jdpair_ca_key.pem"
#define LEAF_CERT_PATH  "/data/jdpair_leaf.pem"
#define LEAF_KEY_PATH   "/data/jdpair_leaf_key.pem"
#define MOBILECONF_PATH "/data/jdpair_ca.mobileconfig"
#define NAMEPATH        "/data/jdmo_name.txt"

static char g_self_ip[64] = "0.0.0.0";
static int g_notified_pair = 0;

/* mbedTLS references errno; the plugin keeps its own. */
static int _jd_errno;
int *__errno_location(void) {
    return &_jd_errno;
}

/* ---- Logging and files --------------------------------------------------- */

static void logbuf(const char *s, int len) {
    int fd = open(LOGPATH, O_WRONLY | O_CREAT | O_APPEND, 0777);
    if (fd >= 0) {
        write(fd, s, len);
        close(fd);
    }
}
static void logln(const char *s) {
    char b[600];
    int n = 0;
    while (s[n] && n < 590)
        b[n] = s[n], n++;
    b[n++] = '\n';
    logbuf(b, n);
}
static void logf(const char *fmt, ...) {
    char b[600];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof(b) - 2, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n > (int)sizeof(b) - 2)
        n = sizeof(b) - 2;
    b[n++] = '\n';
    logbuf(b, n);
}

/* Entropy for mbedTLS comes from the console CSPRNG. The SDK header declares
 * sceRandomGetRandomNumber as void, but the call returns a negative error code on failure. */
static int ps4_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    int (*get_random)(void *, size_t) = (int (*)(void *, size_t))sceRandomGetRandomNumber;
    size_t off = 0;
    while (off < len) {
        size_t c = (len - off) > 64 ? 64 : (len - off);
        if (get_random(buf + off, c) < 0)
            return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        off += c;
    }
    return 0;
}
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (ps4_rng(NULL, output, len) != 0)
        return -1;
    *olen = len;
    return 0;
}

static int read_file(const char *path, unsigned char *buf, size_t cap, size_t *outlen) {
    int fd = open(path, O_RDONLY, 0);
    if (fd < 0)
        return -1;
    size_t n = 0;
    for (;;) {
        if (n >= cap - 1) {
            close(fd);
            return -1;
        }
        ssize_t r = read(fd, buf + n, cap - 1 - n);
        if (r < 0) {
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        n += (size_t)r;
    }
    close(fd);
    buf[n] = 0;
    if (outlen)
        *outlen = n;
    return 0;
}
static int write_file(const char *path, const unsigned char *buf, size_t len, int mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

/* ---- Certificates -------------------------------------------------------- */

static mbedtls_x509_crt g_srvcrt;
static mbedtls_pk_context g_srvkey;
static mbedtls_ctr_drbg_context g_drbg;
/* Public root CAs, used only to verify JDMO when relaying a pairing request. */
static mbedtls_x509_crt g_roots;
static int g_roots_ok = 0;
/* Per-boot secret the name form must send back (blocks cross-site requests). */
static char g_form_tok[33] = {0};

static void rand_uuid(char *out) {
    unsigned char r[16];
    ps4_rng(NULL, r, sizeof(r));
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    static const char *hx = "0123456789abcdef";
    int o = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out[o++] = '-';
        out[o++] = hx[r[i] >> 4];
        out[o++] = hx[r[i] & 0xf];
    }
    out[o] = 0;
}

/* iOS installs a CA from a .mobileconfig profile; Android takes the PEM directly. */
static void build_mobileconfig_from_pem(const char *pem) {
    static char b64[8192];
    int b64len = 0;
    const char *B = "-----BEGIN CERTIFICATE-----";
    const char *E = "-----END CERTIFICATE-----";
    const char *s = strstr(pem, B);
    const char *f = s ? strstr(s, E) : (const char *)0;
    if (!s || !f) {
        logln("mobileconfig: no PEM body; skipping");
        return;
    }
    s += strlen(B);
    for (const char *p = s; p < f && b64len < (int)sizeof(b64) - 1; p++) {
        char c = *p;
        if (c != '\r' && c != '\n' && c != ' ' && c != '\t')
            b64[b64len++] = c;
    }
    b64[b64len] = 0;
    if (b64len <= 0) {
        logln("mobileconfig: empty PEM body; skipping");
        return;
    }
    char uuid1[40], uuid2[40];
    rand_uuid(uuid1);
    rand_uuid(uuid2);
    static char xml[12288];
    int n = 0;
    n += snprintf(xml + n, sizeof(xml) - n,
                  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                  "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                  "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                  "<plist version=\"1.0\"><dict>\n"
                  "  <key>PayloadContent</key><array><dict>\n"
                  "    <key>PayloadType</key><string>com.apple.security.root</string>\n"
                  "    <key>PayloadVersion</key><integer>1</integer>\n"
                  "    <key>PayloadIdentifier</key><string>com.jdmo.jdpair.ca</string>\n"
                  "    <key>PayloadUUID</key><string>%s</string>\n"
                  "    <key>PayloadDisplayName</key><string>JD Pairing CA</string>\n"
                  "    <key>PayloadCertificateFileName</key><string>jdpair_ca.cer</string>\n"
                  "    <key>PayloadContent</key><data>",
                  uuid2);

    if (n + (int)b64len < (int)sizeof(xml) - 512) {
        memcpy(xml + n, b64, b64len);
        n += (int)b64len;
    }
    n += snprintf(xml + n, sizeof(xml) - n,
                  "</data>\n"
                  "  </dict></array>\n"
                  "  <key>PayloadDisplayName</key><string>JD Pairing CA (this PS4)</string>\n"
                  "  <key>PayloadIdentifier</key><string>com.jdmo.jdpair</string>\n"
                  "  <key>PayloadType</key><string>Configuration</string>\n"
                  "  <key>PayloadUUID</key><string>%s</string>\n"
                  "  <key>PayloadVersion</key><integer>1</integer>\n"
                  "</dict></plist>\n",
                  uuid1);
    if (write_file(MOBILECONF_PATH, (const unsigned char *)xml, n, 0644) == 0)
        logln("mobileconfig: written");
    else
        logln("mobileconfig: write FAILED");
}

/* nameConstraints extension (critical): permitted subtree dNSName "just-dance.com". */
static const unsigned char NC_OID[] = {0x55, 0x1d, 0x1e};
static const unsigned char NC_VAL[] = {0x30, 0x14, 0xA0, 0x12, 0x30, 0x10, 0x82, 0x0E, 'j', 'u', 's',
                                       't',  '-',  'd',  'a',  'n',  'c',  'e',  '.',  'c', 'o', 'm'};

static int gen_rsa_key(mbedtls_pk_context *key) {
    int r = mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
    if (r)
        return r;
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*key), mbedtls_ctr_drbg_random, &g_drbg, 2048, 65537);
}

static int write_crt_pem(mbedtls_x509write_cert *crt, const char *path, int mode) {
    static unsigned char pem[4096];
    int r = mbedtls_x509write_crt_pem(crt, pem, sizeof(pem), mbedtls_ctr_drbg_random, &g_drbg);
    if (r)
        return r;
    return write_file(path, pem, strlen((char *)pem), mode);
}
static int write_key_pem(mbedtls_pk_context *key, const char *path, int mode) {
    static unsigned char pem[4096];
    int r = mbedtls_pk_write_key_pem(key, pem, sizeof(pem));
    if (r)
        return r;
    return write_file(path, pem, strlen((char *)pem), mode);
}

static void set_random_serial(mbedtls_x509write_cert *crt) {
    unsigned char s[16];
    ps4_rng(NULL, s, sizeof(s));
    s[0] &= 0x7f;
    if (s[0] == 0)
        s[0] = 1;
    mbedtls_x509write_crt_set_serial_raw(crt, s, sizeof(s));
}

/* Creates the console CA and the prod.just-dance.com certificate on first run. */
static int generate_certs(void) {
    int ok = -1;
    mbedtls_pk_context ca_key, leaf_key;
    mbedtls_x509write_cert ca, leaf;
    mbedtls_pk_init(&ca_key);
    mbedtls_pk_init(&leaf_key);
    mbedtls_x509write_crt_init(&ca);
    mbedtls_x509write_crt_init(&leaf);

    logln("certs: generating per-console CA + leaf (one-time, ~a few seconds)...");
    if (gen_rsa_key(&ca_key) != 0) {
        logln("certs: CA keygen FAILED");
        goto done;
    }
    if (gen_rsa_key(&leaf_key) != 0) {
        logln("certs: leaf keygen FAILED");
        goto done;
    }

    mbedtls_x509write_crt_set_version(&ca, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&ca, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&ca, &ca_key);
    mbedtls_x509write_crt_set_issuer_key(&ca, &ca_key);
    if (mbedtls_x509write_crt_set_subject_name(&ca, "CN=JD Pairing CA,O=JDMO-JB") != 0) {
        logln("certs: CA subject FAILED");
        goto done;
    }
    if (mbedtls_x509write_crt_set_issuer_name(&ca, "CN=JD Pairing CA,O=JDMO-JB") != 0) {
        logln("certs: CA issuer FAILED");
        goto done;
    }
    set_random_serial(&ca);
    mbedtls_x509write_crt_set_validity(&ca, "20200101000000", "20450101000000");
    mbedtls_x509write_crt_set_basic_constraints(&ca, 1, 0);
    mbedtls_x509write_crt_set_key_usage(&ca, MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN);
    mbedtls_x509write_crt_set_subject_key_identifier(&ca);
    mbedtls_x509write_crt_set_authority_key_identifier(&ca);
    if (mbedtls_x509write_crt_set_extension(&ca, (const char *)NC_OID, sizeof(NC_OID), 1, NC_VAL,
                                            sizeof(NC_VAL)) != 0)
        logln("certs: nameConstraints FAILED (continuing)");

    mbedtls_x509write_crt_set_version(&leaf, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&leaf, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&leaf, &leaf_key);
    mbedtls_x509write_crt_set_issuer_key(&leaf, &ca_key);
    if (mbedtls_x509write_crt_set_subject_name(&leaf, "CN=prod.just-dance.com,O=Ubisoft") != 0) {
        logln("certs: leaf subject FAILED");
        goto done;
    }
    if (mbedtls_x509write_crt_set_issuer_name(&leaf, "CN=JD Pairing CA,O=JDMO-JB") != 0) {
        logln("certs: leaf issuer FAILED");
        goto done;
    }
    set_random_serial(&leaf);
    mbedtls_x509write_crt_set_validity(&leaf, "20200101000000", "20400101000000");
    mbedtls_x509write_crt_set_basic_constraints(&leaf, 0, 0);
    mbedtls_x509write_crt_set_key_usage(&leaf,
                                        MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_ENCIPHERMENT);
    mbedtls_x509write_crt_set_subject_key_identifier(&leaf);
    mbedtls_x509write_crt_set_authority_key_identifier(&leaf);
    {
        mbedtls_asn1_sequence eku;
        memset(&eku, 0, sizeof(eku));
        eku.buf.tag = MBEDTLS_ASN1_OID;
        eku.buf.p = (unsigned char *)MBEDTLS_OID_SERVER_AUTH;
        eku.buf.len = sizeof(MBEDTLS_OID_SERVER_AUTH) - 1;
        eku.next = NULL;
        mbedtls_x509write_crt_set_ext_key_usage(&leaf, &eku);
    }
    {
        mbedtls_x509_san_list s0, s1;
        memset(&s0, 0, sizeof(s0));
        memset(&s1, 0, sizeof(s1));
        s0.node.type = MBEDTLS_X509_SAN_DNS_NAME;
        s0.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
        s0.node.san.unstructured_name.p = (unsigned char *)REDIRECT_HOST;
        s0.node.san.unstructured_name.len = strlen(REDIRECT_HOST);
        s0.next = &s1;
        s1.node.type = MBEDTLS_X509_SAN_DNS_NAME;
        s1.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
        s1.node.san.unstructured_name.p = (unsigned char *)ALT_HOST;
        s1.node.san.unstructured_name.len = strlen(ALT_HOST);
        s1.next = NULL;
        if (mbedtls_x509write_crt_set_subject_alternative_name(&leaf, &s0) != 0) {
            logln("certs: leaf SAN FAILED");
            goto done;
        }
    }

    if (write_key_pem(&ca_key, CA_KEY_PATH, 0600) != 0) {
        logln("certs: write CA key FAILED");
        goto done;
    }
    if (write_crt_pem(&ca, CA_CERT_PATH, 0644) != 0) {
        logln("certs: write CA cert FAILED");
        goto done;
    }
    if (write_key_pem(&leaf_key, LEAF_KEY_PATH, 0600) != 0) {
        logln("certs: write leaf key FAILED");
        goto done;
    }
    if (write_crt_pem(&leaf, LEAF_CERT_PATH, 0644) != 0) {
        logln("certs: write leaf cert FAILED");
        goto done;
    }
    logln("certs: generated and saved to /data (install /data/jdpair_ca.pem on the phone)");
    ok = 0;
done:
    mbedtls_x509write_crt_free(&ca);
    mbedtls_x509write_crt_free(&leaf);
    mbedtls_pk_free(&ca_key);
    mbedtls_pk_free(&leaf_key);
    return ok;
}

static int load_leaf(void) {
    static unsigned char cbuf[8192], kbuf[8192];
    size_t clen = 0, klen = 0;
    if (read_file(LEAF_CERT_PATH, cbuf, sizeof(cbuf), &clen) != 0)
        return -1;
    if (read_file(LEAF_KEY_PATH, kbuf, sizeof(kbuf), &klen) != 0)
        return -1;
    if (mbedtls_x509_crt_parse(&g_srvcrt, cbuf, clen + 1) != 0) {
        logln("certs: leaf cert parse FAILED");
        return -1;
    }
    if (mbedtls_pk_parse_key(&g_srvkey, kbuf, klen + 1, NULL, 0, mbedtls_ctr_drbg_random, &g_drbg) != 0) {
        logln("certs: leaf key parse FAILED");
        return -1;
    }
    return 0;
}

static int ensure_certs(void) {
    mbedtls_x509_crt_init(&g_srvcrt);
    mbedtls_pk_init(&g_srvkey);

    if (load_leaf() != 0) {
        logln("certs: none found (or unreadable) -> generating");
        mbedtls_x509_crt_free(&g_srvcrt);
        mbedtls_pk_free(&g_srvkey);
        mbedtls_x509_crt_init(&g_srvcrt);
        mbedtls_pk_init(&g_srvkey);
        if (generate_certs() != 0)
            return -1;
        if (load_leaf() != 0)
            return -1;
    } else {
        logln("certs: loaded existing leaf from /data");
    }

    {
        static unsigned char cabuf[8192];
        size_t calen = 0;
        if (read_file(CA_CERT_PATH, cabuf, sizeof(cabuf), &calen) == 0)
            build_mobileconfig_from_pem((const char *)cabuf);
        else
            logln("mobileconfig: CA cert unreadable; skipping");
    }
    return 0;
}

/* ---- DNS ------------------------------------------------------------------ */

#define DNS_WORKERS  4
#define DNS_TYPE_A   1
#define DNS_CLASS_IN 1

/* Only devices on the local network are answered, so the console never acts as an open resolver. */
static int is_lan_addr(const struct sockaddr_in *a) {
    const unsigned char *o = (const unsigned char *)&a->sin_addr.s_addr;
    unsigned int ip =
        ((unsigned)o[0] << 24) | ((unsigned)o[1] << 16) | ((unsigned)o[2] << 8) | (unsigned)o[3];
    return ((ip >> 24) == 10) || ((ip >> 20) == 0xAC1) || ((ip >> 16) == 0xC0A8) || ((ip >> 24) == 127) ||
           ((ip >> 16) == 0xA9FE) || ((ip >> 22) == 0x191);
}

/* Sends one query to the upstream resolver and returns the length of its reply, or -1.
 * The socket is connected, so only packets from the resolver are accepted, and the reply
 * must carry the query's ID. */
static int dns_exchange(const unsigned char *q, int qlen, unsigned char *r, int rcap) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in up;
    memset(&up, 0, sizeof(up));
    up.sin_family = AF_INET;
    up.sin_port = htons(DNS_PORT);
    up.sin_addr.s_addr = inet_addr(DNS_UPSTREAM);
    int rn = -1;
    if (connect(s, (struct sockaddr *)&up, sizeof(up)) == 0 && send(s, q, qlen, 0) == qlen)
        rn = recv(s, r, rcap, 0);
    close(s);
    if (rn < 12 || r[0] != q[0] || r[1] != q[1])
        return -1;
    return rn;
}

/* Skips an encoded name starting at msg[i]; returns the index after it, or -1. */
static int dns_skip_name(const unsigned char *msg, int len, int i) {
    while (i < len) {
        int l = msg[i];
        if (l == 0)
            return i + 1;
        if ((l & 0xc0) == 0xc0)
            return i + 2 <= len ? i + 2 : -1;
        if (l > 63)
            return -1;
        i += 1 + l;
    }
    return -1;
}

/* Reads the question name, lower-cased, into out. Returns the index of its terminating zero, or -1. */
static int dns_qname(const unsigned char *msg, int len, char *out, int outsz) {
    int i = 12, o = 0;
    if (len < 12)
        return -1;
    while (i < len && msg[i]) {
        int l = msg[i++];
        if (l > 63 || i + l > len || o + l + 1 >= outsz)
            return -1;
        if (o)
            out[o++] = '.';
        for (int k = 0; k < l; k++) {
            char c = msg[i++];
            out[o++] = (c >= 'A' && c <= 'Z') ? c + 32 : c;
        }
    }
    out[o] = 0;
    return i < len ? i : -1;
}

/* IPv4 address lookup through the upstream resolver, used to reach JDMO. */
static int resolve_host(const char *host, char *ipout, int ipcap) {
    unsigned char q[512];
    if (ps4_rng(NULL, q, 2) != 0)
        return -1;
    int n = 2;
    static const unsigned char hdr[10] = {0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
    memcpy(q + n, hdr, sizeof(hdr));
    n += sizeof(hdr);
    for (const char *p = host; *p;) {
        const char *dot = strchr(p, '.');
        int l = dot ? (int)(dot - p) : (int)strlen(p);
        if (l <= 0 || l > 63 || n + l + 6 > (int)sizeof(q))
            return -1;
        q[n++] = (unsigned char)l;
        memcpy(q + n, p, l);
        n += l;
        if (!dot)
            break;
        p = dot + 1;
    }
    q[n++] = 0;
    q[n++] = 0;
    q[n++] = DNS_TYPE_A;
    q[n++] = 0;
    q[n++] = DNS_CLASS_IN;

    unsigned char r[1024];
    int rn = dns_exchange(q, n, r, sizeof(r));
    if (rn < 0)
        return -1;
    int answers = (r[6] << 8) | r[7];
    int i = dns_skip_name(r, rn, 12);
    if (i < 0)
        return -1;
    i += 4;
    for (int k = 0; k < answers; k++) {
        i = dns_skip_name(r, rn, i);
        if (i < 0 || i + 10 > rn)
            return -1;
        int type = (r[i] << 8) | r[i + 1];
        int rdlen = (r[i + 8] << 8) | r[i + 9];
        int rd = i + 10;
        if (rd + rdlen > rn)
            return -1;
        if (type == DNS_TYPE_A && rdlen == 4) {
            snprintf(ipout, ipcap, "%u.%u.%u.%u", r[rd], r[rd + 1], r[rd + 2], r[rd + 3]);
            return 0;
        }
        i = rd + rdlen;
    }
    return -1;
}

/* Answers a lookup for the pairing host. An IPv4 lookup gets the console's address; every other
 * type (IPv6, HTTPS records, ...) gets an empty answer, so the phone has no way around the console.
 * qend is the index just past the question. */
static int dns_answer_local(const unsigned char *q, int qend, int qtype, unsigned char *out) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    int with_addr = qtype == DNS_TYPE_A && sscanf(g_self_ip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4;
    int n = 0;
    out[n++] = q[0];
    out[n++] = q[1];
    out[n++] = 0x81; /* response, recursion desired */
    out[n++] = 0x80; /* recursion available, no error */
    out[n++] = 0;
    out[n++] = 1;
    out[n++] = 0;
    out[n++] = with_addr ? 1 : 0;
    memset(out + n, 0, 4);
    n += 4;
    memcpy(out + n, q + 12, qend - 12);
    n += qend - 12;
    if (with_addr) {
        static const unsigned char rr[12] = {0xc0, 0x0c, 0, DNS_TYPE_A, 0, DNS_CLASS_IN, 0, 0, 0, 60, 0, 4};
        memcpy(out + n, rr, sizeof(rr));
        n += sizeof(rr);
        out[n++] = (unsigned char)a;
        out[n++] = (unsigned char)b;
        out[n++] = (unsigned char)c;
        out[n++] = (unsigned char)d;
    }
    return n;
}

/* Several of these run on the same socket, so one slow upstream reply never holds up the others. */
static void *dns_thread(void *arg) {
    int s = (int)(intptr_t)arg;
    unsigned char q[1500], r[2048];
    for (;;) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        int n = recvfrom(s, q, sizeof(q), 0, (struct sockaddr *)&cli, &cl);
        if (n <= 12 || !is_lan_addr(&cli) || (q[2] & 0x80))
            continue;
        char name[256];
        int t = dns_qname(q, n, name, sizeof(name));
        if (t < 0)
            continue;
        if (strcmp(name, REDIRECT_HOST) == 0) {
            int standard = (q[2] & 0x78) == 0 && q[4] == 0 && q[5] == 1;
            if (!standard || t + 5 > n)
                continue;
            int qtype = (q[t + 1] << 8) | q[t + 2];
            int rn = dns_answer_local(q, t + 5, qtype, r);
            sendto(s, r, rn, 0, (struct sockaddr *)&cli, cl);
            if (qtype == DNS_TYPE_A)
                logf("dns: %s -> %s", name, g_self_ip);
        } else {
            int rn = dns_exchange(q, n, r, sizeof(r));
            if (rn > 0)
                sendto(s, r, rn, 0, (struct sockaddr *)&cli, cl);
        }
    }
    return NULL;
}

/* ---- HTTP setup page (:80) ----------------------------------------------- */

#define DEFAULT_NAME   "JDMOPlayer"
#define NAME_MAX_LEN   16
#define FORM_TOKEN_LEN 32

/* The inline CSS and JS are allowed by their SHA-256 hashes in the Content-Security-Policy. */
static const char PAGE_CSS[] =
    "@font-face{font-family:JDPairSans;"
    "src:url(https://db.onlinewebfonts.com/t/4d1a97eb449e4a6711e2933d11206208.woff2) format('woff2'),"
    "url(https://db.onlinewebfonts.com/t/4d1a97eb449e4a6711e2933d11206208.woff) format('woff');"
    "font-weight:400;font-display:swap}"
    "@font-face{font-family:JDPairSans;"
    "src:url(https://db.onlinewebfonts.com/t/01d273202731e44f0f1187f3afcaf156.woff2) format('woff2'),"
    "url(https://db.onlinewebfonts.com/t/01d273202731e44f0f1187f3afcaf156.woff) format('woff');"
    "font-weight:700;font-display:swap}"
    ":root{color-scheme:dark}"
    "*{box-sizing:border-box}"
    "html,body{margin:0;min-height:100%;background:#111827;color:#e2e8f0;font:16px/1.5 JDPairSans,"
    "ui-sans-serif,-apple-system,'Segoe UI',Roboto,system-ui,sans-serif}"
    ".bar{position:sticky;top:0;z-index:50;max-width:36rem;margin:0 auto;padding:12px 12px 0}"
    ".bar>div{display:flex;align-items:center;justify-content:space-between;gap:.5rem;"
    "min-height:64px;padding:0 12px 0 14px;background:rgba(0,0,0,.1);border:1px solid rgba(255,255,"
    "255,.1);border-radius:16px;box-shadow:0 10px 15px -3px rgba(0,0,0,.1),0 4px 6px -4px rgba(0,0,0,"
    ".1);-webkit-backdrop-filter:blur(24px);backdrop-filter:blur(24px)}"
    ".brand{display:block;height:32px;width:auto}"
    ".pills{display:flex;gap:4px}"
    ".pill{display:inline-block;padding:6px 14px;border:2px solid transparent;border-radius:999px;"
    "color:rgba(255,255,255,.7);font-size:14px;font-weight:500;line-height:20px;"
    "transition:all .2s cubic-bezier(.4,0,.2,1)}"
    ".pill:hover{color:#fff;background:rgba(255,255,255,.08)}"
    ".pill.on{background:#f7eaf7;border-color:#5b17b8;color:#b1348a}"
    "main{max-width:36rem;margin:0 auto;padding:1.5rem 1.25rem 3rem;transition:opacity .2s ease,"
    "transform .2s ease}"
    ".crumbs{font-size:12.8px;color:#6b7280;margin:0 0 .75rem}"
    ".crumbs b{color:#fa7af1;font-weight:600}"
    "h1{font-size:32px;line-height:1.2;font-weight:800;margin:0 0 .4rem;"
    "background:linear-gradient(90deg,#f9fafb,#e5e7eb);-webkit-background-clip:text;"
    "background-clip:text;color:transparent}"
    ".sub{font-size:15.2px;color:#9ca3af;margin:0 0 1.5rem}"
    "b,strong{color:#e5e7eb;font-weight:600}"
    ".crumbs,h1,.sub,.card,main>p,footer{opacity:0;animation:fadeIn .5s ease forwards}"
    ".sub{animation-delay:.05s}"
    ".card{animation-delay:.1s}"
    ".card+.card{animation-delay:.18s}"
    ".card+.card+.card{animation-delay:.26s}"
    ".card+.card+.card+.card{animation-delay:.34s}"
    "main>p,footer{animation-delay:.3s}"
    "main>.crumbs{animation-delay:0s}"
    ".card{background:rgba(139,92,246,.04);border:1px solid rgba(139,92,246,.1);border-radius:12px;"
    "padding:1.25rem 1.5rem;margin:0 0 1rem;font-size:14.4px;line-height:1.7;color:#9ca3af;"
    "transition:all .25s}"
    ".card:hover{background:rgba(139,92,246,.07);border-color:rgba(139,92,246,.2)}"
    "h2{display:inline-block;font-size:17.6px;line-height:1.5;font-weight:700;margin:0 0 .5rem;"
    "background:linear-gradient(90deg,#f3f4f6,#e33cd7);-webkit-background-clip:text;"
    "background-clip:text;color:transparent}"
    "p{margin:.4rem 0}"
    "ul{list-style:none;padding:0;margin:.25rem 0}"
    "li{position:relative;padding-left:20px;margin:.45rem 0;line-height:1.5}"
    "li:before{content:'\\2192';position:absolute;left:0;color:#e879f9;transition:transform .2s}"
    "li:hover:before{transform:translateX(3px)}"
    "a{color:#fa7af1;text-decoration:none;transition:color .2s}"
    "a:hover{color:#f5d0fe}"
    ".btn{display:inline-block;padding:8px 20px;border:0;border-radius:12px;"
    "background:linear-gradient(90deg,#5b17b8 0%,#8a1fa8 55%,#b1348a 100%);color:#fff;font:inherit;"
    "font-size:14px;font-weight:500;line-height:20px;cursor:pointer;"
    "transition:filter .2s cubic-bezier(.4,0,.2,1),transform .2s cubic-bezier(.4,0,.2,1)}"
    ".btn:hover{color:#fff;filter:brightness(1.12);transform:translateY(-1px)}"
    ".btn:active{transform:scale(.98)}"
    "label{font-size:12.8px;color:#9ca3af}"
    "input[type=text]{display:block;width:100%;padding:.65rem .8rem;margin:.4rem 0 .9rem;"
    "border-radius:12px;border:1px solid rgba(139,92,246,.25);background:rgba(0,0,0,.2);"
    "color:#f1f5f9;font:inherit;font-size:15px;transition:border-color .2s,box-shadow .2s}"
    "input[type=text]:focus{outline:none;border-color:#fa7af1;box-shadow:0 0 0 3px rgba(232,121,249,.2)}"
    ".muted{color:#6b7280;font-size:12.8px}"
    ".note{background:rgba(234,179,8,.06);border-color:rgba(234,179,8,.2)}"
    ".note:hover{background:rgba(234,179,8,.1);border-color:rgba(234,179,8,.3)}"
    ".note h2{background:none;color:#fde68a}"
    "footer{color:#4b5563;font-size:12px;margin-top:2rem;text-align:center}"
    "body.leaving main{opacity:0;transform:translateY(-6px)}"
    "@keyframes fadeIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}"
    "@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}"
    ".crumbs,h1,.sub,.card,main>p,footer{opacity:1}}";

/* Fades the page out before same-site navigation. Certificate downloads are left alone. */
static const char PAGE_JS[] =
    "(function(){"
    "var b=document.body,D=200;"
    "function go(f){b.classList.add('leaving');setTimeout(f,D)}"
    "document.addEventListener('click',function(e){"
    "var a=e.target.closest('a');"
    "if(!a||a.target||a.origin!==location.origin||/^\\/ca\\./.test(a.pathname)||e.ctrlKey||e.metaKey)return;"
    "e.preventDefault();"
    "go(function(){location.href=a.href})});"
    "var f=document.querySelector('form');"
    "if(f)f.addEventListener('submit',function(e){e.preventDefault();go(function(){f.submit()})});"
    "addEventListener('pageshow',function(){b.classList.remove('leaving')})"
    "})();";

static const char NAME_REMINDER[] =
    "<div class=\"card note\"><h2>Pick a name</h2><p>You're showing up as <b>" DEFAULT_NAME "</b> "
    "on the scoreboard, like everyone else who hasn't chosen one. <a href=\"/name\">Choose your own</a>.</p>"
    "</div>";

enum page_id { PAGE_SETUP, PAGE_NAME };

static char g_csp[384];
static char g_page[12288]; /* the HTTP server handles one request at a time */

/* A client that connects and goes quiet must not stall the single-threaded servers. */
static void set_io_timeouts(int fd) {
    struct timeval tv = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0)
            return;
        p += n;
        len -= (size_t)n;
    }
}

static void send_status(int cfd, const char *status) {
    char hdr[128];
    int n =
        snprintf(hdr, sizeof(hdr), "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
    send_all(cfd, hdr, (size_t)n);
}

static void send_response(int cfd, const char *ctype, const char *extra_headers, const void *body,
                          size_t len) {
    char hdr[768];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %u\r\n"
                     "X-Content-Type-Options: nosniff\r\n%sConnection: close\r\n\r\n",
                     ctype, (unsigned)len, extra_headers);
    if (n < 0 || n >= (int)sizeof(hdr))
        return;
    send_all(cfd, hdr, (size_t)n);
    send_all(cfd, body, len);
}

static void send_file(int cfd, const char *ctype, const char *path) {
    static unsigned char buf[16384];
    size_t len = 0;
    if (read_file(path, buf, sizeof(buf), &len) != 0) {
        send_status(cfd, "404 Not Found");
        return;
    }
    send_response(cfd, ctype, "", buf, len);
}

static void send_logo(int cfd) {
    send_response(cfd, "image/png", "Cache-Control: max-age=86400\r\n", LOGO_PNG, sizeof(LOGO_PNG));
}

static void send_mobileconfig(int cfd) {
    int fd = open(MOBILECONF_PATH, O_RDONLY, 0);
    if (fd >= 0) {
        close(fd);
    } else {
        static unsigned char pem[8192];
        if (read_file(CA_CERT_PATH, pem, sizeof(pem), NULL) == 0)
            build_mobileconfig_from_pem((const char *)pem);
    }
    send_file(cfd, "application/x-apple-aspen-config", MOBILECONF_PATH);
}

static void sha256_b64(const char *text, char *out, size_t cap) {
    unsigned char h[32];
    size_t olen = 0;
    mbedtls_sha256((const unsigned char *)text, strlen(text), h, 0);
    if (mbedtls_base64_encode((unsigned char *)out, cap, &olen, h, sizeof(h)) != 0)
        olen = 0;
    out[olen] = 0;
}

/* Only our own CSS and JS may run, fonts come from OnlineWebFonts and images from the console. */
static void build_csp(void) {
    char css_hash[48], js_hash[48];
    sha256_b64(PAGE_CSS, css_hash, sizeof(css_hash));
    sha256_b64(PAGE_JS, js_hash, sizeof(js_hash));
    snprintf(
        g_csp, sizeof(g_csp),
        "default-src 'none'; style-src 'sha256-%s'; script-src 'sha256-%s'; img-src 'self'; "
        "font-src https://db.onlinewebfonts.com; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        css_hash, js_hash);
}

static void send_page(int cfd, enum page_id page, const char *crumb, const char *body) {
    int n = snprintf(g_page, sizeof(g_page),
                     "<!doctype html><html lang=en><meta charset=utf-8>"
                     "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
                     "<title>Just Dance pairing</title><style>%s</style><body>"
                     "<header class=\"bar\"><div>"
                     "<img class=\"brand\" src=\"/logo.png\" alt=\"Just Dance Melody Online\" width=\"72\" "
                     "height=\"32\">"
                     "<nav class=\"pills\"><a class=\"pill%s\" href=\"/\">Setup</a>"
                     "<a class=\"pill%s\" href=\"/name\">Name</a></nav>"
                     "</div></header>"
                     "<main><p class=\"crumbs\">%s<b>%s</b></p>%s"
                     "<footer>JDMO-JB &middot; unofficial add-on for JDMO</footer></main>"
                     "<script>%s</script>",
                     PAGE_CSS, page == PAGE_SETUP ? " on" : "", page == PAGE_NAME ? " on" : "",
                     page == PAGE_SETUP ? "" : "Setup / ", crumb, body, PAGE_JS);
    if (n < 0 || n >= (int)sizeof(g_page)) {
        logln("http: page truncated");
        n = (int)strlen(g_page);
    }
    if (!g_csp[0])
        build_csp();
    char headers[512];
    snprintf(headers, sizeof(headers),
             "Cache-Control: no-store\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
             "Content-Security-Policy: %s\r\n",
             g_csp);
    send_response(cfd, "text/html; charset=utf-8", headers, g_page, (size_t)n);
}

/* ---- Request parsing ----------------------------------------------------- */

static int hexv(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Copies the request target ("/path?query") out of the request line. */
static void parse_target(const char *req, char *out, size_t cap) {
    out[0] = 0;
    const char *sp = strchr(req, ' ');
    if (!sp)
        return;
    const char *sp2 = strchr(sp + 1, ' ');
    size_t len = sp2 ? (size_t)(sp2 - (sp + 1)) : 0;
    if (len > 0 && len < cap) {
        memcpy(out, sp + 1, len);
        out[len] = 0;
    }
}

/* Requests must be addressed to the console IP, which defeats DNS rebinding. */
static int host_is_console(const char *req) {
    char host[80] = {0};
    const char *end = strstr(req, "\r\n\r\n");
    for (const char *h = req; !end || h < end;) {
        const char *eol = strstr(h, "\r\n");
        if (!eol)
            break;
        if (strncasecmp(h, "Host:", 5) == 0) {
            const char *v = h + 5;
            while (*v == ' ' || *v == '\t')
                v++;
            size_t len = (size_t)(eol - v);
            if (len > 0 && len < sizeof(host)) {
                memcpy(host, v, len);
                host[len] = 0;
            }
            break;
        }
        h = eol + 2;
    }
    char *port = strchr(host, ':');
    if (port && strcmp(port, ":80") == 0)
        *port = 0;
    return strcmp(host, g_self_ip) == 0;
}

/* Returns the raw value of `key` in a query string, terminated by '&' or the end of the string. */
static const char *query_param(const char *query, const char *key) {
    size_t klen = strlen(key);
    for (const char *p = query; p && *p;) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=')
            return p + klen + 1;
        p = strchr(p, '&');
        if (p)
            p++;
    }
    return NULL;
}

static void url_decode(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; in[i] && in[i] != '&' && o < cap - 1; i++) {
        int hi, lo;
        if (in[i] == '+') {
            out[o++] = ' ';
        } else if (in[i] == '%' && (hi = hexv(in[i + 1])) >= 0 && (lo = hexv(in[i + 2])) >= 0) {
            out[o++] = (char)(hi * 16 + lo);
            i += 2;
        } else {
            out[o++] = in[i];
        }
    }
    out[o] = 0;
}

/* Constant-time comparison against the per-boot form token. */
static int form_token_ok(const char *t) {
    if (!t || !g_form_tok[0])
        return 0;
    unsigned char diff = 0;
    int i = 0;
    for (; i < FORM_TOKEN_LEN && t[i]; i++)
        diff |= (unsigned char)(t[i] ^ g_form_tok[i]);
    return i == FORM_TOKEN_LEN && diff == 0 && (t[i] == 0 || t[i] == '&');
}

/* Keeps letters, digits, - and _ (the characters npfix accepts), stopping at whitespace. */
static int sanitize_name(const char *in, char out[NAME_MAX_LEN + 1]) {
    int o = 0;
    for (int i = 0; in[i] && o < NAME_MAX_LEN; i++) {
        char c = in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            break;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
            c == '_')
            out[o++] = c;
    }
    out[o] = 0;
    return o;
}

/* Reads the saved in-game name. Returns its length, 0 if none is set. */
static int load_name(char out[NAME_MAX_LEN + 1]) {
    char raw[64];
    out[0] = 0;
    if (read_file(NAMEPATH, (unsigned char *)raw, sizeof(raw), NULL) != 0)
        return 0;
    return sanitize_name(raw, out);
}

/* ---- Pages --------------------------------------------------------------- */

static void page_setup(int cfd) {
    char name[NAME_MAX_LEN + 1];
    int have = load_name(name) > 0;
    char body[3072];
    snprintf(
        body, sizeof(body),
        "<h1>Just Dance pairing</h1>"
        "<p class=\"sub\">Set up this phone to score in <b>Just Dance 2021</b> on your PS4.</p>%s"
        "<div class=\"card\"><h2>1. Install the certificate</h2><ul>"
        "<li><b>iPhone or iPad:</b> tap <a href=\"/ca.mobileconfig\">Install profile</a>, then install "
        "JD Pairing CA in Settings &rsaquo; General &rsaquo; VPN &amp; Device Management. Turn it on in "
        "Settings &rsaquo; General &rsaquo; About &rsaquo; Certificate Trust Settings.</li>"
        "<li><b>Android:</b> download <a href=\"/ca.pem\">the certificate</a> and install it in "
        "Settings &rsaquo; Security &rsaquo; Encryption &amp; credentials &rsaquo; Install a certificate "
        "&rsaquo; CA certificate.</li></ul>"
        "<p class=\"muted\">This certificate was made by your PS4 and only works for Just Dance "
        "pairing.</p></div>"
        "<div class=\"card\"><h2>2. Point DNS at the PS4</h2>"
        "<p>In your Wi-Fi settings, set this phone's DNS server to <b>%s</b>.</p></div>"
        "<div class=\"card\"><h2>3. Your name</h2><p>%s%s%s</p>"
        "<a class=\"btn\" href=\"/name\">%s</a></div>",
        have ? "" : NAME_REMINDER, g_self_ip, have ? "You're playing as <b>" : "No name set yet.",
        have ? name : "", have ? "</b>." : "", have ? "Change name" : "Choose a name");
    send_page(cfd, PAGE_SETUP, "Phone pairing", body);
}

static void page_name_form(int cfd) {
    char name[NAME_MAX_LEN + 1];
    int have = load_name(name) > 0;
    char body[2048];
    snprintf(body, sizeof(body),
             "<h1>Your name</h1>"
             "<p class=\"sub\">The name other players see on the <b>JDMO</b> scoreboard.</p>%s"
             "<div class=\"card\"><form action=\"/name\" method=\"get\">"
             "<input type=\"hidden\" name=\"t\" value=\"%s\">"
             "<label for=\"n\">Name</label>"
             "<input type=\"text\" id=\"n\" name=\"n\" maxlength=\"16\" autocapitalize=\"off\" "
             "autocorrect=\"off\" spellcheck=\"false\" value=\"%s\" placeholder=\"Your name\">"
             "<button type=\"submit\" class=\"btn\">Save</button></form>"
             "<p class=\"muted\">Up to 16 characters: letters, numbers, hyphens and underscores. "
             "Restart Just Dance to apply it.</p></div>",
             have ? "" : NAME_REMINDER, g_form_tok, name);
    send_page(cfd, PAGE_NAME, "Your name", body);
}

static void page_name_saved(int cfd, const char *name) {
    char body[768];
    snprintf(body, sizeof(body),
             "<h1>Saved</h1><p class=\"sub\">Your scoreboard name is set.</p>"
             "<div class=\"card\"><h2>You're now %s</h2>"
             "<p>Restart Just Dance for the new name to show up.</p></div>"
             "<p><a href=\"/name\">Change it again</a> &middot; <a href=\"/\">Back to setup</a></p>",
             name);
    send_page(cfd, PAGE_NAME, "Saved", body);
}

static void page_name_rejected(int cfd) {
    send_page(cfd, PAGE_NAME, "Your name",
              "<h1>Try another name</h1>"
              "<div class=\"card\"><p>That name had no usable characters. Use letters, numbers, hyphens "
              "or underscores.</p></div>"
              "<p><a href=\"/name\">Try again</a></p>");
}

/* GET /name shows the form; GET /name?t=<token>&n=<name> saves the name. */
static void handle_name(int cfd, const char *query) {
    const char *n = query ? query_param(query, "n") : NULL;
    if (n && !form_token_ok(query_param(query, "t"))) {
        logln("http: name change without a valid form token -> refused");
        n = NULL;
    }
    if (!n) {
        page_name_form(cfd);
        return;
    }
    char decoded[128], name[NAME_MAX_LEN + 1];
    url_decode(n, decoded, sizeof(decoded));
    int len = sanitize_name(decoded, name);
    if (len == 0) {
        page_name_rejected(cfd);
        return;
    }
    write_file(NAMEPATH, (const unsigned char *)name, (size_t)len, 0644);
    logf("http: in-game name set -> %s", name);
    page_name_saved(cfd, name);
}

/* Logs the path without its query string, which can carry the form token. */
static void log_request(const char *target) {
    char path[64];
    size_t i = 0;
    for (; target[i] && target[i] != '?' && i < sizeof(path) - 1; i++)
        path[i] = (target[i] > 0x20 && target[i] < 0x7f) ? target[i] : '.';
    path[i] = 0;
    logf("http: GET %s%s", path, target[i] == '?' ? "?..." : "");
}

static int path_is(const char *target, const char *path) {
    size_t len = strlen(path);
    return strncmp(target, path, len) == 0 && (target[len] == 0 || target[len] == '?');
}

static void http_handle(int cfd) {
    char req[1024];
    int n = recv(cfd, req, sizeof(req) - 1, 0);
    if (n <= 0)
        return;
    req[n] = 0;

    char target[256];
    parse_target(req, target, sizeof(target));
    log_request(target);

    if (!host_is_console(req)) {
        send_status(cfd, "421 Misdirected Request");
        logln("http: wrong Host header -> refused");
        return;
    }

    const char *query = strchr(target, '?');
    if (query)
        query++;

    if (path_is(target, "/logo.png"))
        send_logo(cfd);
    else if (path_is(target, "/ca.pem") || path_is(target, "/ca.cer") || path_is(target, "/jdpair_ca.pem"))
        send_file(cfd, "application/x-x509-ca-cert", CA_CERT_PATH);
    else if (path_is(target, "/ca.mobileconfig") || path_is(target, "/jdpair.mobileconfig"))
        send_mobileconfig(cfd);
    else if (path_is(target, "/name"))
        handle_name(cfd, query);
    else
        page_setup(cfd);
}

static void *http_thread(void *arg) {
    int ls = (int)(intptr_t)arg;
    if (listen(ls, 8) < 0) {
        logln("http: listen failed");
        return NULL;
    }
    logln("http: up on :80 (open http://<console-ip>/ on the phone)");
    for (;;) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        int cfd = accept(ls, (struct sockaddr *)&cli, &cl);
        if (cfd < 0)
            continue;
        if (is_lan_addr(&cli)) {
            set_io_timeouts(cfd);
            http_handle(cfd);
        }
        close(cfd);
    }
}

/* ---- Pairing relay (:443) ------------------------------------------------ */

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = (int)(intptr_t)ctx;
    ssize_t n = send(fd, buf, len, 0);
    return (n < 0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}
static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = (int)(intptr_t)ctx;
    ssize_t n = recv(fd, buf, len, 0);
    return (n < 0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}

/* mbedTLS is built without calendar time here, so certificate dates are checked against the
   console clock. If the clock is clearly unset (before 2025) the date check is skipped. */
static long long days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    long long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}
static long long x509_secs(const mbedtls_x509_time *t) {
    return days_from_civil(t->year, (unsigned)t->mon, (unsigned)t->day) * 86400LL + t->hour * 3600LL +
           t->min * 60LL + t->sec;
}
static int jd_verify_dates(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    (void)ctx;
    (void)depth;
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0)
        return 0;
    long long now = (long long)tv.tv_sec;
    if (now < 1735689600LL)
        return 0;
    if (now > x509_secs(&crt->valid_to))
        *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
    if (now < x509_secs(&crt->valid_from))
        *flags |= MBEDTLS_X509_BADCERT_FUTURE;
    return 0;
}
/* Sends the phone request to JDMO over TLS verified against the bundled roots. */
static int proxy_to_jmcs(const char *req, int reqlen, char *resp, int respcap) {
    char ip[64];
    if (resolve_host(JMCS_UPSTREAM, ip, sizeof(ip)) != 0) {
        logln("proxy: resolve JDMO failed");
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct timeval tv = {8, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(JMCS_PORT);
    a.sin_addr.s_addr = inet_addr(ip);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
        logln("proxy: connect JDMO failed");
        close(fd);
        return -1;
    }
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    int ret = -1, total = 0;
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    if (!g_roots_ok) {
        logln("proxy: no root CAs loaded -> refusing to relay unverified");
        goto done;
    }
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &g_roots, NULL);
    mbedtls_ssl_conf_verify(&conf, jd_verify_dates, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_setup(&ssl, &conf);
    mbedtls_ssl_set_hostname(&ssl, JMCS_UPSTREAM);
    mbedtls_ssl_set_bio(&ssl, (void *)(intptr_t)fd, bio_send, bio_recv, NULL);
    if (mbedtls_ssl_handshake(&ssl) != 0) {
        logf("proxy: JDMO handshake failed (cert verify flags 0x%x)",
             (unsigned)mbedtls_ssl_get_verify_result(&ssl));
        goto done;
    }
    logln("proxy: JDMO certificate verified");
    {
        int off = 0;
        while (off < reqlen) {
            int w = mbedtls_ssl_write(&ssl, (const unsigned char *)req + off, reqlen - off);
            if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (w <= 0)
                goto done;
            off += w;
        }
    }
    for (;;) {
        int rd = mbedtls_ssl_read(&ssl, (unsigned char *)resp + total, respcap - 1 - total);
        if (rd == MBEDTLS_ERR_SSL_WANT_READ || rd == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (rd <= 0)
            break;
        total += rd;
        if (total >= respcap - 1)
            break;
    }
    resp[total] = 0;
    ret = total;
done:
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    close(fd);
    return ret;
}

/* Handles one phone connection: /sessions/ requests go to JDMO and the returned pairingUrl is
   rewritten to this console. All buffers are bounded; oversized requests are rejected. */
static void handle_client(int cfd) {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_own_cert(&conf, &g_srvcrt, &g_srvkey);
    mbedtls_ssl_setup(&ssl, &conf);
    mbedtls_ssl_set_bio(&ssl, (void *)(intptr_t)cfd, bio_send, bio_recv, NULL);
    if (mbedtls_ssl_handshake(&ssl) != 0) {
        logln("tls: client handshake failed");
        goto done;
    }

    static char req[16384];
    int rlen = 0;
    char *he = NULL;
    for (;;) {
        int rd = mbedtls_ssl_read(&ssl, (unsigned char *)req + rlen, sizeof(req) - 1 - rlen);
        if (rd == MBEDTLS_ERR_SSL_WANT_READ || rd == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (rd <= 0)
            goto done;
        rlen += rd;
        req[rlen] = 0;
        he = strstr(req, "\r\n\r\n");
        if (he)
            break;
        if (rlen >= (int)sizeof(req) - 1)
            break;
    }
    if (!he) {
        logln("tls: no header end");
        goto done;
    }
    {
        char *nl = strstr(req, "\r\n");
        int L = nl ? (int)(nl - req) : 0;
        if (L > 200)
            L = 200;
        char line[220];
        memcpy(line, req, L);
        line[L] = 0;
        logf("tls: %s", line);
    }

    int hdrlen = (int)(he - req) + 4;

    int clen = 0;
    {
        char *cl = req;
        while (cl && cl < he) {
            if (strncasecmp(cl, "Content-Length:", 15) == 0) {
                clen = atoi(cl + 15);
                break;
            }
            char *e2 = strstr(cl, "\r\n");
            if (!e2 || e2 >= he)
                break;
            cl = e2 + 2;
        }
    }
    int havebody = rlen - hdrlen;
    while (clen > 0 && havebody < clen && rlen < (int)sizeof(req) - 1) {
        int rd = mbedtls_ssl_read(&ssl, (unsigned char *)req + rlen, sizeof(req) - 1 - rlen);
        if (rd == MBEDTLS_ERR_SSL_WANT_READ || rd == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (rd <= 0)
            break;
        rlen += rd;
        havebody = rlen - hdrlen;
    }

    static char resp[32768];
    if (strstr(req, "/sessions/")) {

        static char fwd[16384];
        int fn = 0, ovf = 0;
        char *p = req;
        int host_done = 0;
#define FWD_PUT(src, len)                                                                                    \
    do {                                                                                                     \
        int _l = (len);                                                                                      \
        if (_l < 0 || fn + _l > (int)sizeof(fwd)) {                                                          \
            ovf = 1;                                                                                         \
        } else {                                                                                             \
            memcpy(fwd + fn, (src), _l);                                                                     \
            fn += _l;                                                                                        \
        }                                                                                                    \
    } while (0)
        while (p < he && !ovf) {
            char *eol = strstr(p, "\r\n");
            if (!eol || eol > he)
                break;
            int l2 = (int)(eol - p);
            if (strncasecmp(p, "Host:", 5) == 0) {
                if (!host_done) {
                    host_done = 1;
                    FWD_PUT("Host: ", 6);
                    FWD_PUT(JMCS_UPSTREAM, (int)strlen(JMCS_UPSTREAM));
                    FWD_PUT("\r\n", 2);
                }
            } else if (strncasecmp(p, "Connection:", 11) == 0) {
            } else if (strncasecmp(p, "Accept-Encoding:", 16) == 0) {
            } else if (strncasecmp(p, "TE:", 3) == 0) {
            } else {
                FWD_PUT(p, l2);
                FWD_PUT("\r\n", 2);
            }
            p = eol + 2;
        }
        FWD_PUT("Connection: close\r\n\r\n", 21);
        int blen = rlen - hdrlen;
        if (blen > 0)
            FWD_PUT(req + hdrlen, blen);
#undef FWD_PUT
        int rn = ovf ? -1 : proxy_to_jmcs(fwd, fn, resp, sizeof(resp));
        if (ovf)
            logln("tls: request too large -> rejected");
        if (rn > 0) {
            resp[rn < (int)sizeof(resp) ? rn : (int)sizeof(resp) - 1] = 0;

            char *rb = strstr(resp, "\r\n\r\n");
            char *body = rb ? rb + 4 : resp;
            int bodylen = rn - (int)(body - resp);
            if (bodylen < 0)
                bodylen = 0;

            static char nb[16384];
            int nl = 0;
            int rewrote = 0;
            char *k = strstr(body, "\"pairingUrl\"");
            if (k && k < body + bodylen) {
                char *colon = strchr(k, ':');
                char *q1 = colon ? strchr(colon, '\"') : NULL;
                char *q2 = q1 ? strchr(q1 + 1, '\"') : NULL;
                if (q1 && q2 && q2 < body + bodylen) {
                    char url[96];
                    int ul = snprintf(url, sizeof(url), "https://%s:8080", g_self_ip);
                    int pre = (int)(q1 + 1 - body), suf = bodylen - (int)(q2 - body);
                    if (ul > 0 && ul < (int)sizeof(url) && pre >= 0 && suf >= 0 &&
                        pre + ul + suf < (int)sizeof(nb)) {
                        memcpy(nb, body, pre);
                        nl = pre;
                        memcpy(nb + nl, url, ul);
                        nl += ul;
                        memcpy(nb + nl, q2, suf);
                        nl += suf;
                        nb[nl] = 0;
                        rewrote = 1;
                        logf("tls: rewrote pairingUrl -> %s", url);
                    }
                }
            }
            if (!rewrote) {
                nl = bodylen < (int)sizeof(nb) - 1 ? bodylen : (int)sizeof(nb) - 1;
                memcpy(nb, body, nl);
                nb[nl] = 0;
            }

            static char out[20000];
            int ol = snprintf(out, sizeof(out),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                              "%d\r\nConnection: close\r\n\r\n",
                              nl);
            if (ol < 0 || ol >= (int)sizeof(out))
                ol = 0;
            else if (ol + nl < (int)sizeof(out)) {
                memcpy(out + ol, nb, nl);
                ol += nl;
            }
            int off = 0;
            while (off < ol) {
                int w = mbedtls_ssl_write(&ssl, (const unsigned char *)out + off, ol - off);
                if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE)
                    continue;
                if (w <= 0)
                    break;
                off += w;
            }
            if (!g_notified_pair) {
                g_notified_pair = 1;
                logln("*** PAIRING RELAYED TO JDMO ***");
            }
        } else {
            const char *e = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            mbedtls_ssl_write(&ssl, (const unsigned char *)e, strlen(e));
            logln("tls: proxy FAILED");
        }
    } else {
        const char *ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                         "2\r\nConnection: close\r\n\r\n{}";
        mbedtls_ssl_write(&ssl, (const unsigned char *)ok, strlen(ok));
    }
done:
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    close(cfd);
}
static void *https_thread(void *arg) {
    int ls = (int)(intptr_t)arg;
    if (listen(ls, 8) < 0) {
        logln("tls: listen failed");
        return NULL;
    }
    logln("tls: up on :443 - ready!");
    for (;;) {
        struct sockaddr_in cli;
        socklen_t cl = sizeof(cli);
        int cfd = accept(ls, (struct sockaddr *)&cli, &cl);
        if (cfd < 0)
            continue;
        if (!is_lan_addr(&cli)) {
            close(cfd);
            continue;
        }
        set_io_timeouts(cfd);
        handle_client(cfd);
    }
}

/* ---- Startup ------------------------------------------------------------- */

static void detect_self_ip(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(53);
    a.sin_addr.s_addr = inet_addr(DNS_UPSTREAM);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) {
        struct sockaddr_in me;
        socklen_t ml = sizeof(me);
        if (getsockname(s, (struct sockaddr *)&me, &ml) == 0)
            inet_ntop(AF_INET, &me.sin_addr, g_self_ip, sizeof(g_self_ip));
    }
    close(s);
}

/* Binds the privileged ports with temporary root, then drops privileges before serving. */
static void *boot_thread(void *arg) {
    (void)arg;
    logln("=== JDMO-JB " JDMO_JB_VERSION ": phone pairing ===");
    sceSysmoduleLoadModule(ORBIS_SYSMODULE_RANDOM);
    detect_self_ip();
    logf("console IP = %s", g_self_ip);

    struct jailbreak_backup jb;
    memset(&jb, 0, sizeof(jb));
    int jr = sys_sdk_jailbreak(&jb);
    logf("jailbreak %s", jr == 0 ? "OK" : "returned nonzero");

    int yes = 1;
    int ds = socket(AF_INET, SOCK_DGRAM, 0);
    if (ds >= 0)
        setsockopt(ds, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr.s_addr = INADDR_ANY;
    da.sin_port = htons(DNS_PORT);
    int dbind = (ds >= 0) ? bind(ds, (struct sockaddr *)&da, sizeof(da)) : -1;
    logln(dbind == 0 ? "bind :53 OK" : "bind :53 FAILED");

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls >= 0)
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in la;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = INADDR_ANY;
    la.sin_port = htons(HTTPS_PORT);
    int lbind = (ls >= 0) ? bind(ls, (struct sockaddr *)&la, sizeof(la)) : -1;
    logln(lbind == 0 ? "bind :443 OK" : "bind :443 FAILED");

    int hs = socket(AF_INET, SOCK_STREAM, 0);
    if (hs >= 0)
        setsockopt(hs, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in ha;
    memset(&ha, 0, sizeof(ha));
    ha.sin_family = AF_INET;
    ha.sin_addr.s_addr = INADDR_ANY;
    ha.sin_port = htons(HTTP_PORT);
    int hbind = (hs >= 0) ? bind(hs, (struct sockaddr *)&ha, sizeof(ha)) : -1;
    logln(hbind == 0 ? "bind :80 OK" : "bind :80 FAILED (CA still reachable via FTP)");

    sys_sdk_unjailbreak(&jb);
    logln("privileges dropped");

    if (dbind != 0 || lbind != 0) {
        logln("FATAL: could not bind :53/:443; aborting");
        return NULL;
    }

    mbedtls_ctr_drbg_init(&g_drbg);
    if (mbedtls_ctr_drbg_seed(&g_drbg, ps4_rng, NULL, (const unsigned char *)"jdpair", 6) != 0) {
        logln("drbg seed FAILED");
        return NULL;
    }

    if (ensure_certs() != 0) {
        logln("FATAL: no usable certificate; aborting");
        return NULL;
    }

    mbedtls_x509_crt_init(&g_roots);
    {
        int r = mbedtls_x509_crt_parse(&g_roots, (const unsigned char *)JD_CA_BUNDLE, sizeof(JD_CA_BUNDLE));
        int n = 0;
        for (mbedtls_x509_crt *c = &g_roots; c && c->raw.len; c = c->next)
            n++;
        g_roots_ok = (r >= 0 && n > 0);
        logf("roots: %d public CAs loaded%s", n, g_roots_ok ? "" : " - FAILED (pairing relay disabled)");
    }
    {
        unsigned char rb[16];
        if (mbedtls_ctr_drbg_random(&g_drbg, rb, sizeof(rb)) == 0) {
            static const char hx[] = "0123456789abcdef";
            for (int i = 0; i < 16; i++) {
                g_form_tok[2 * i] = hx[rb[i] >> 4];
                g_form_tok[2 * i + 1] = hx[rb[i] & 15];
            }
            g_form_tok[32] = 0;
        }
    }

    pthread_attr_t det;
    pthread_attr_init(&det);
    pthread_attr_setdetachstate(&det, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    for (int i = 0; i < DNS_WORKERS; i++)
        pthread_create(&t, &det, dns_thread, (void *)(intptr_t)ds);
    logf("dns: up on :53 (%s -> %s)", REDIRECT_HOST, g_self_ip);
    pthread_create(&t, &det, https_thread, (void *)(intptr_t)ls);
    if (hbind == 0)
        pthread_create(&t, &det, http_thread, (void *)(intptr_t)hs);
    pthread_attr_destroy(&det);
    logln("boot: servers launched");
    return NULL;
}

void jdpair_start(void) {
    int off = open(PAIRING_OFF_PATH, O_RDONLY, 0);
    if (off >= 0) {
        close(off);
        logln("pairing is turned off (" PAIRING_OFF_PATH " exists)");
        return;
    }
    pthread_attr_t det;
    pthread_attr_init(&det);
    pthread_attr_setdetachstate(&det, PTHREAD_CREATE_DETACHED);
    pthread_t b;
    pthread_create(&b, &det, boot_thread, NULL);
    pthread_attr_destroy(&det);
}
