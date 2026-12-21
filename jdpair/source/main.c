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
 *   :853  DNS over TLS for the iPhone profile, which sends only prod.just-dance.com here
 *
 * The certificate authority is generated on the console the first time the plugin runs. It is
 * limited to just-dance.com, and its private key is discarded once the pairing certificate is signed.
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
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "plugin_common.h"
#include "GoldHEN.h"
#include "jdmo_jb.h"
#include <orbis/Random.h>
#include <orbis/Sysmodule.h>
#include <orbis/libkernel.h>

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

/* OpenOrbis' sys/socket.h carries Linux's numbers for these options, but the PS4 kernel is
 * FreeBSD's and rejects them, which would leave every socket without a timeout. */
#ifdef __FreeBSD__
#undef SO_REUSEADDR
#undef SO_SNDTIMEO
#undef SO_RCVTIMEO
#define SO_REUSEADDR 0x0004
#define SO_SNDTIMEO  0x1005
#define SO_RCVTIMEO  0x1006
#define SO_NOSIGPIPE 0x0800
#endif

#include "ca_bundle.h"
#include "logo_png.h"
#define REDIRECT_HOST    "prod.just-dance.com"
#define JMCS_UPSTREAM    "jmcs-main.c0llydoll.com"
#define JMCS_PORT        443
#define DNS_UPSTREAM     "1.1.1.1"
#define DNS_PORT         53
#define HTTPS_PORT       443
#define HTTP_PORT        80
#define DOT_PORT         853
#define LOGPATH          "/data/jdpair.log"
#define PAIRING_OFF_PATH "/data/jdmo_nopair"

#define CA_CERT_PATH   "/data/jdpair_ca.pem"
#define LEAF_CERT_PATH "/data/jdpair_leaf.pem"
#define LEAF_KEY_PATH  "/data/jdpair_leaf_key.pem"
/* Left behind by versions before 1.3.2; removed at startup. */
#define OLD_CA_KEY_PATH     "/data/jdpair_ca_key.pem"
#define OLD_MOBILECONF_PATH "/data/jdpair_ca.mobileconfig"
#define NAMEPATH            "/data/jdmo_name.txt"

static char g_self_ip[64] = "0.0.0.0";
static int g_notified_pair = 0;
static int g_dot_up = 0;

/* mbedTLS references errno; the plugin keeps its own. */
static int _jd_errno;
int *__errno_location(void) {
    return &_jd_errno;
}

/* ---- Logging and files --------------------------------------------------- */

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

/* The iPhone profile installs the console's CA and, when the encrypted DNS listener is up, sends
 * lookups for the pairing host (and nothing else) to the console over DNS-over-TLS while on Wi-Fi.
 * It is built per request because it carries the console's current IP. Returns its length, or -1. */
static int build_mobileconfig(char *xml, int cap) {
    static unsigned char pem[8192];
    static char b64[8192];
    size_t pemlen = 0;
    if (read_file(CA_CERT_PATH, pem, sizeof(pem), &pemlen) != 0)
        return -1;
    const char *B = "-----BEGIN CERTIFICATE-----";
    const char *E = "-----END CERTIFICATE-----";
    const char *s = strstr((const char *)pem, B);
    const char *f = s ? strstr(s, E) : (const char *)0;
    if (!s || !f)
        return -1;
    int b64len = 0;
    for (const char *p = s + strlen(B); p < f && b64len < (int)sizeof(b64) - 1; p++) {
        if (*p != '\r' && *p != '\n' && *p != ' ' && *p != '\t')
            b64[b64len++] = *p;
    }
    b64[b64len] = 0;
    if (b64len == 0)
        return -1;

    char uuid_profile[40], uuid_ca[40], uuid_dns[40];
    rand_uuid(uuid_profile);
    rand_uuid(uuid_ca);
    rand_uuid(uuid_dns);
    char dns[1536] = "";
    if (g_dot_up) {
        snprintf(dns, sizeof(dns),
                 "  <dict>\n"
                 "    <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>\n"
                 "    <key>PayloadVersion</key><integer>1</integer>\n"
                 "    <key>PayloadIdentifier</key><string>com.jdmo.jdpair.dns</string>\n"
                 "    <key>PayloadUUID</key><string>%s</string>\n"
                 "    <key>PayloadDisplayName</key><string>Just Dance pairing DNS</string>\n"
                 "    <key>DNSSettings</key><dict>\n"
                 "      <key>DNSProtocol</key><string>TLS</string>\n"
                 "      <key>ServerName</key><string>" REDIRECT_HOST "</string>\n"
                 "      <key>ServerAddresses</key><array><string>%s</string></array>\n"
                 "      <key>SupplementalMatchDomains</key><array><string>" REDIRECT_HOST
                 "</string></array>\n"
                 "    </dict>\n"
                 "    <key>OnDemandRules</key><array>\n"
                 "      <dict><key>Action</key><string>Connect</string>"
                 "<key>InterfaceTypeMatch</key><string>WiFi</string></dict>\n"
                 "      <dict><key>Action</key><string>Disconnect</string></dict>\n"
                 "    </array>\n"
                 "  </dict>\n",
                 uuid_dns, g_self_ip);
    }
    int n = snprintf(xml, cap,
                     "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                     "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                     "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                     "<plist version=\"1.0\"><dict>\n"
                     "  <key>PayloadContent</key><array>\n"
                     "  <dict>\n"
                     "    <key>PayloadType</key><string>com.apple.security.root</string>\n"
                     "    <key>PayloadVersion</key><integer>1</integer>\n"
                     "    <key>PayloadIdentifier</key><string>com.jdmo.jdpair.ca</string>\n"
                     "    <key>PayloadUUID</key><string>%s</string>\n"
                     "    <key>PayloadDisplayName</key><string>JD Pairing CA</string>\n"
                     "    <key>PayloadCertificateFileName</key><string>jdpair_ca.cer</string>\n"
                     "    <key>PayloadContent</key><data>%s</data>\n"
                     "  </dict>\n"
                     "%s"
                     "  </array>\n"
                     "  <key>PayloadDisplayName</key><string>Just Dance pairing (this PS4)</string>\n"
                     "  <key>PayloadIdentifier</key><string>com.jdmo.jdpair</string>\n"
                     "  <key>PayloadType</key><string>Configuration</string>\n"
                     "  <key>PayloadUUID</key><string>%s</string>\n"
                     "  <key>PayloadVersion</key><integer>1</integer>\n"
                     "</dict></plist>\n",
                     uuid_ca, b64, dns, uuid_profile);
    return (n > 0 && n < cap) ? n : -1;
}

/* ---- Certificates -------------------------------------------------------- */

/* mbedTLS is built without calendar time here, so certificate dates are handled with the
   console clock. A clock before 2025 is treated as unset. */
#define CLOCK_VALID_FROM 1735689600LL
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
static void civil_from_days(long long z, int *y, unsigned *m, unsigned *d) {
    z += 719468;
    long long era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int)(yoe + era * 400) + (*m <= 2);
}

/* Formats a time as YYYYMMDDhhmmss for mbedtls_x509write_crt_set_validity. */
static void x509_time_str(long long secs, char out[16]) {
    int y;
    unsigned m, d;
    long long days = secs / 86400, rem = secs % 86400;
    civil_from_days(days, &y, &m, &d);
    snprintf(out, 16, "%04d%02u%02u%02d%02d%02d", y, m, d, (int)(rem / 3600), (int)(rem / 60 % 60),
             (int)(rem % 60));
}

static long long console_time(void) {
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0 || (long long)tv.tv_sec < CLOCK_VALID_FROM)
        return 0;
    return (long long)tv.tv_sec;
}

/* iOS rejects TLS server certificates valid for more than 825 days, so the pairing certificate
   covers 800 days from the console clock and is replaced, with a new CA, when it nears expiry. */
#define LEAF_DAYS       800
#define LEAF_MAX_DAYS   825
#define LEAF_RENEW_DAYS 30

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

/* Creates the console CA and the prod.just-dance.com certificate. */
static int generate_certs(void) {
    int ok = -1;
    mbedtls_pk_context ca_key, leaf_key;
    mbedtls_x509write_cert ca, leaf;
    mbedtls_pk_init(&ca_key);
    mbedtls_pk_init(&leaf_key);
    mbedtls_x509write_crt_init(&ca);
    mbedtls_x509write_crt_init(&leaf);

    logln("certs: generating per-console CA + leaf (takes a few seconds)...");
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
                                            sizeof(NC_VAL)) != 0) {
        logln("certs: nameConstraints FAILED");
        goto done;
    }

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
    {
        long long now = console_time();
        if (now == 0)
            now = CLOCK_VALID_FROM + 86400;
        char from[16], to[16];
        x509_time_str(now - 86400, from);
        x509_time_str(now - 86400 + LEAF_DAYS * 86400LL, to);
        mbedtls_x509write_crt_set_validity(&leaf, from, to);
    }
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
        mbedtls_x509_san_list s0;
        memset(&s0, 0, sizeof(s0));
        s0.node.type = MBEDTLS_X509_SAN_DNS_NAME;
        s0.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
        s0.node.san.unstructured_name.p = (unsigned char *)REDIRECT_HOST;
        s0.node.san.unstructured_name.len = strlen(REDIRECT_HOST);
        s0.next = NULL;
        if (mbedtls_x509write_crt_set_subject_alternative_name(&leaf, &s0) != 0) {
            logln("certs: leaf SAN FAILED");
            goto done;
        }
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

/* True when the loaded certificate is one iOS would reject or is about to expire. */
static int leaf_needs_renewal(void) {
    long long from = x509_secs(&g_srvcrt.valid_from), to = x509_secs(&g_srvcrt.valid_to);
    if (to - from > LEAF_MAX_DAYS * 86400LL)
        return 1;
    long long now = console_time();
    return now != 0 && now > to - LEAF_RENEW_DAYS * 86400LL;
}

static int ensure_certs(void) {
    mbedtls_x509_crt_init(&g_srvcrt);
    mbedtls_pk_init(&g_srvkey);

    int have = load_leaf() == 0;
    if (have && leaf_needs_renewal()) {
        logln("certs: replacing the certificate (expiring, or too long-lived for iOS); "
              "set up the phone again");
        have = 0;
    }
    if (!have) {
        logln("certs: none usable -> generating");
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

/* Builds a REFUSED reply that echoes the question. */
static int dns_answer_refused(const unsigned char *q, int qend, unsigned char *out) {
    out[0] = q[0];
    out[1] = q[1];
    out[2] = 0x80 | (q[2] & 0x01);
    out[3] = 0x05;
    out[4] = 0;
    out[5] = 1;
    memset(out + 6, 0, 6);
    memcpy(out + 12, q + 12, qend - 12);
    return qend;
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

/* A 1x1 transparent PNG. The setup page loads it from the pairing host over HTTP and HTTPS to
 * check that the phone's lookups reach the console and that it trusts the certificate. */
#define CHECK_PATH "/jdmo-check.png"
static const unsigned char CHECK_PNG[] = {
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
    0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
    0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78,
    0xda, 0x63, 0x60, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x7a, 0xa8,
    0x57, 0x50, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82};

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
    ".ok{color:#86efac;font-weight:600}.bad{color:#fca5a5;font-weight:600}"
    "footer{color:#4b5563;font-size:12px;margin-top:2rem;text-align:center}"
    "body.leaving main{opacity:0;transform:translateY(-6px)}"
    "@keyframes fadeIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}"
    "@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}"
    ".crumbs,h1,.sub,.card,main>p,footer{opacity:1}}";

/* Fades the page out before same-site navigation (certificate downloads are left alone) and runs
 * the setup check: loading the check image through the pairing host over HTTP shows whether the
 * phone's lookups reach the console, and over HTTPS whether the phone trusts the certificate. */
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
    "addEventListener('pageshow',function(){b.classList.remove('leaving')});"
    "var c1=document.getElementById('c1'),c2=document.getElementById('c2');"
    "function probe(u,cb){var i=new Image(),d=0,t=setTimeout(function(){end(0)},6000);"
    "function end(v){if(d)return;d=1;clearTimeout(t);cb(v)}"
    "i.onload=function(){end(1)};i.onerror=function(){end(0)};i.src=u+'?r='+Math.random()}"
    "function show(e,ok,txt){e.textContent=txt;e.className=ok?'ok':'bad'}"
    "if(c1)probe('http://" REDIRECT_HOST CHECK_PATH "',function(a){"
    "if(!a){show(c1,0,'no');show(c2,0,'not checked yet');return}"
    "show(c1,1,'yes');"
    "probe('https://" REDIRECT_HOST CHECK_PATH "',function(t){show(c2,t,t?'yes':'no')})})"
    "})();";

static const char NAME_REMINDER[] =
    "<div class=\"card note\"><h2>Pick a name</h2><p>You're showing up as <b>" DEFAULT_NAME "</b> "
    "on the scoreboard, like everyone else who hasn't chosen one. <a href=\"/name\">Choose your own</a>.</p>"
    "</div>";

enum page_id { PAGE_SETUP, PAGE_NAME };

static char g_csp[384];
static char g_page[16384]; /* the HTTP server handles one request at a time */

/* Timeouts so a peer that goes quiet can't stall the single-threaded servers, and no SIGPIPE when
 * a peer has already closed the connection, which would otherwise end the game. */
static void set_socket_options(int fd) {
    static int warned;
    struct timeval tv = {10, 0};
    int r = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    r |= setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int yes = 1;
    r |= setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
    if (r != 0 && !warned) {
        warned = 1;
        logln("net: socket options unavailable");
    }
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
    static char xml[12288];
    int n = build_mobileconfig(xml, sizeof(xml));
    if (n < 0) {
        logln("http: profile unavailable");
        send_status(cfd, "404 Not Found");
        return;
    }
    send_response(cfd, "application/x-apple-aspen-config", "Cache-Control: no-store\r\n", xml, (size_t)n);
}

static void sha256_b64(const char *text, char *out, size_t cap) {
    unsigned char h[32];
    size_t olen = 0;
    mbedtls_sha256((const unsigned char *)text, strlen(text), h, 0);
    if (mbedtls_base64_encode((unsigned char *)out, cap, &olen, h, sizeof(h)) != 0)
        olen = 0;
    out[olen] = 0;
}

/* Only our own CSS and JS may run, fonts come from OnlineWebFonts and images from the console
 * (directly, or through the pairing host for the setup check). */
static void build_csp(void) {
    char css_hash[48], js_hash[48];
    sha256_b64(PAGE_CSS, css_hash, sizeof(css_hash));
    sha256_b64(PAGE_JS, js_hash, sizeof(js_hash));
    snprintf(
        g_csp, sizeof(g_csp),
        "default-src 'none'; style-src 'sha256-%s'; script-src 'sha256-%s'; "
        "img-src 'self' http://" REDIRECT_HOST " https://" REDIRECT_HOST "; "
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

/* Copies the Host header value, without a ":80" port, into host. */
static void request_host(const char *req, char *host, size_t cap) {
    host[0] = 0;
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
            if (len > 0 && len < cap) {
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
    char dns[640];
    if (g_dot_up)
        snprintf(dns, sizeof(dns),
                 "<div class=\"card\"><h2>2. Android: point DNS at the PS4</h2>"
                 "<p>In this phone's Wi-Fi settings, set the DNS server to <b>%s</b> and leave the second "
                 "one empty.</p><p class=\"muted\">iPhones and iPads skip this step: the profile already "
                 "sends Just Dance to the PS4.</p></div>",
                 g_self_ip);
    else
        snprintf(dns, sizeof(dns),
                 "<div class=\"card\"><h2>2. Point DNS at the PS4</h2>"
                 "<p>In this phone's Wi-Fi settings, set the DNS server to <b>%s</b> and leave the second "
                 "one empty.</p></div>",
                 g_self_ip);
    char body[4096];
    snprintf(
        body, sizeof(body),
        "<h1>Just Dance pairing</h1>"
        "<p class=\"sub\">Set up this phone to score in <b>Just Dance 2021</b> on your PS4.</p>%s"
        "<div class=\"card\"><h2>1. Install the certificate</h2><ul>"
        "<li><b>iPhone or iPad:</b> tap <a href=\"/ca.mobileconfig\">Install profile</a>, then install "
        "it in Settings &rsaquo; General &rsaquo; VPN &amp; Device Management. Turn on JD Pairing CA in "
        "Settings &rsaquo; General &rsaquo; About &rsaquo; Certificate Trust Settings.</li>"
        "<li><b>Android:</b> download <a href=\"/ca.pem\">the certificate</a> and install it in "
        "Settings &rsaquo; Security &rsaquo; Encryption &amp; credentials &rsaquo; Install a certificate "
        "&rsaquo; CA certificate.</li></ul>"
        "<p class=\"muted\">This certificate was made by your PS4 and only works for Just Dance "
        "pairing.</p></div>"
        "%s"
        "<div class=\"card\"><h2>3. Check this phone</h2>"
        "<p>Just Dance reaches the PS4: <span id=\"c1\">checking</span></p>"
        "<p>Certificate trusted: <span id=\"c2\">checking</span></p>"
        "<p class=\"muted\">Reload this page after each change. If the first says no, redo step 1 on an "
        "iPhone or step 2 on Android. If only the second says no, turn the certificate on in "
        "Certificate Trust Settings (iPhone) or install it again (Android). Safari with iCloud Private "
        "Relay or a content blocker can say no even when the phone is set up, so try another browser "
        "if only Safari does.</p></div>"
        "<div class=\"card\"><h2>4. Your name</h2><p>%s%s%s</p>"
        "<a class=\"btn\" href=\"/name\">%s</a></div>",
        have ? "" : NAME_REMINDER, dns, have ? "You're playing as <b>" : "No name set yet.", have ? name : "",
        have ? "</b>." : "", have ? "Change name" : "Choose a name");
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

    /* Requests must be addressed to the console IP, which defeats DNS rebinding. The only
     * exception is the check image, which the setup page loads through the pairing host. */
    char host[80];
    request_host(req, host, sizeof(host));
    if (path_is(target, CHECK_PATH) && strcasecmp(host, REDIRECT_HOST) == 0) {
        send_response(cfd, "image/png", "Cache-Control: no-store\r\n", CHECK_PNG, sizeof(CHECK_PNG));
        return;
    }
    if (strcmp(host, g_self_ip) != 0) {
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
            set_socket_options(cfd);
            http_handle(cfd);
        }
        close(cfd);
    }
}

/* ---- Pairing relay (:443) ------------------------------------------------ */

/* A TLS connection with a deadline for everything it reads, so a peer that trickles bytes can't
 * hold the thread past it. */
struct conn {
    int fd;
    long long deadline_ms;
};

static long long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    struct conn *c = ctx;
    ssize_t n = send(c->fd, buf, len, 0);
    return (n < 0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}
static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    struct conn *c = ctx;
    long long wait = c->deadline_ms - now_ms();
    struct pollfd pf = {c->fd, POLLIN, 0};
    if (wait <= 0 || poll(&pf, 1, (int)wait) <= 0)
        return MBEDTLS_ERR_SSL_TIMEOUT;
    ssize_t n = recv(c->fd, buf, len, 0);
    return (n < 0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}

static int jd_verify_dates(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    (void)ctx;
    (void)depth;
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0)
        return 0;
    long long now = (long long)tv.tv_sec;
    if (now < CLOCK_VALID_FROM)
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
    set_socket_options(fd);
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
    struct conn up = {fd, now_ms() + 15000};
    mbedtls_ssl_set_bio(&ssl, &up, bio_send, bio_recv, NULL);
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

/* Logs why a phone's handshake failed. A failure after the certificate was sent almost always means
 * the phone doesn't trust it; a failure while reading the hello points at the protocol. */
static void log_handshake_error(const char *who, mbedtls_ssl_context *ssl, int ret) {
    int st = ssl->MBEDTLS_PRIVATE(state);
    int alert = ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE ? ssl->MBEDTLS_PRIVATE(in_msg)[1] : 0;
    int cert_sent = st == MBEDTLS_SSL_CLIENT_CERTIFICATE || st == MBEDTLS_SSL_CLIENT_KEY_EXCHANGE ||
                    st == MBEDTLS_SSL_CLIENT_FINISHED || st == MBEDTLS_SSL_END_OF_EARLY_DATA ||
                    st == MBEDTLS_SSL_CLIENT_CERTIFICATE_VERIFY ||
                    st == MBEDTLS_SSL_CLIENT_CHANGE_CIPHER_SPEC;
    logf("%s: handshake failed at step %d (-0x%04x, alert %d)%s", who, st, (unsigned)-ret, alert,
         cert_sent ? ": the phone rejected the certificate" : "");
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
    struct conn phone = {cfd, now_ms() + 10000};
    mbedtls_ssl_set_bio(&ssl, &phone, bio_send, bio_recv, NULL);
    int hs = mbedtls_ssl_handshake(&ssl);
    if (hs != 0) {
        log_handshake_error("tls", &ssl, hs);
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
        for (int i = 0; i < L; i++)
            line[i] = (req[i] >= 0x20 && req[i] < 0x7f) ? req[i] : '.';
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
    int is_sessions = 0;
    {
        const char *sp = strchr(req, ' ');
        is_sessions = sp && sp < he && strncmp(sp + 1, "/sessions/", 10) == 0;
    }
    if (is_sessions) {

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
    } else if (strncmp(req, "GET " CHECK_PATH, 4 + strlen(CHECK_PATH)) == 0) {
        static char img[256];
        int il = snprintf(img, sizeof(img),
                          "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %u\r\n"
                          "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                          (unsigned)sizeof(CHECK_PNG));
        if (il > 0 && il + (int)sizeof(CHECK_PNG) < (int)sizeof(img)) {
            memcpy(img + il, CHECK_PNG, sizeof(CHECK_PNG));
            mbedtls_ssl_write(&ssl, (const unsigned char *)img, il + (int)sizeof(CHECK_PNG));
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
/* ---- Encrypted DNS for the iPhone profile (:853) ------------------------- */

/* Reads exactly len bytes; returns 0, or -1 on error, close or timeout. */
static int ssl_read_exact(mbedtls_ssl_context *ssl, unsigned char *buf, int len) {
    int got = 0;
    while (got < len) {
        int rd = mbedtls_ssl_read(ssl, buf + got, len - got);
        if (rd == MBEDTLS_ERR_SSL_WANT_READ || rd == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (rd <= 0)
            return -1;
        got += rd;
    }
    return 0;
}

/* DNS over TLS (RFC 7858). Only the pairing host is answered; anything else is refused, since the
 * profile only sends that one name here. The connection is closed once the phone goes quiet so the
 * pairing relay, which shares this thread, is never kept waiting. */
static void handle_dot_client(int cfd) {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_own_cert(&conf, &g_srvcrt, &g_srvkey);
    mbedtls_ssl_setup(&ssl, &conf);
    struct conn phone = {cfd, now_ms() + 4000};
    mbedtls_ssl_set_bio(&ssl, &phone, bio_send, bio_recv, NULL);
    int hs = mbedtls_ssl_handshake(&ssl);
    if (hs != 0) {
        log_handshake_error("dot", &ssl, hs);
        goto done;
    }
    for (int answered = 0; answered < 16; answered++) {
        /* After the first answer, wait briefly for pipelined queries, then hand the thread back. */
        if (answered > 0 && !mbedtls_ssl_check_pending(&ssl)) {
            struct pollfd pf = {cfd, POLLIN, 0};
            if (poll(&pf, 1, 300) <= 0)
                break;
        }
        unsigned char lenb[2], q[512], r[600];
        if (ssl_read_exact(&ssl, lenb, 2) != 0)
            break;
        int qlen = (lenb[0] << 8) | lenb[1];
        if (qlen <= 12 || qlen > (int)sizeof(q) || ssl_read_exact(&ssl, q, qlen) != 0)
            break;
        if (q[2] & 0x80)
            break;
        char name[256];
        int t = dns_qname(q, qlen, name, sizeof(name));
        int standard = (q[2] & 0x78) == 0 && q[4] == 0 && q[5] == 1;
        if (t < 0 || t + 5 > qlen || !standard)
            break;
        int qtype = (q[t + 1] << 8) | q[t + 2];
        int rn;
        if (strcmp(name, REDIRECT_HOST) == 0) {
            rn = dns_answer_local(q, t + 5, qtype, r + 2);
            if (qtype == DNS_TYPE_A)
                logf("dot: %s -> %s", name, g_self_ip);
        } else {
            rn = dns_answer_refused(q, t + 5, r + 2);
        }
        r[0] = (unsigned char)(rn >> 8);
        r[1] = (unsigned char)rn;
        int off = 0, total = rn + 2;
        while (off < total) {
            int w = mbedtls_ssl_write(&ssl, r + off, total - off);
            if (w == MBEDTLS_ERR_SSL_WANT_READ || w == MBEDTLS_ERR_SSL_WANT_WRITE)
                continue;
            if (w <= 0)
                goto done;
            off += w;
        }
    }
done:
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    close(cfd);
}

/* mbedTLS is built without thread support, so the relay and the DNS-over-TLS listener share one
 * thread and handle one connection at a time. */
static int g_tls_sock = -1, g_dot_sock = -1;

static void *tls_thread(void *arg) {
    (void)arg;
    int ls = g_tls_sock, dot = g_dot_sock;
    if (listen(ls, 8) < 0) {
        logln("tls: listen failed");
        return NULL;
    }
    if (dot >= 0 && listen(dot, 8) < 0) {
        logln("dot: listen failed");
        close(dot);
        dot = -1;
    }
    logln("tls: up on :443 - ready!");
    if (dot >= 0)
        logln("dot: up on :853 (iPhone profile DNS)");
    for (;;) {
        struct pollfd pf[2] = {{ls, POLLIN, 0}, {dot, POLLIN, 0}};
        if (poll(pf, dot >= 0 ? 2 : 1, -1) <= 0)
            continue;
        for (int i = 0; i < 2; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & POLLIN))
                continue;
            struct sockaddr_in cli;
            socklen_t cl = sizeof(cli);
            int cfd = accept(pf[i].fd, (struct sockaddr *)&cli, &cl);
            if (cfd < 0)
                continue;
            if (!is_lan_addr(&cli)) {
                close(cfd);
                continue;
            }
            set_socket_options(cfd);
            if (i == 0)
                handle_client(cfd);
            else
                handle_dot_client(cfd);
        }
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

/* Shows a PS4 notification. */
static void notify(const char *text) {
    static OrbisNotificationRequest req;
    memset(&req, 0, sizeof(req));
    req.type = NotificationRequest;
    req.targetId = -1;
    req.useIconImageUri = 1;
    snprintf(req.message, sizeof(req.message), "%s", text);
    snprintf(req.iconUri, sizeof(req.iconUri), "%s", TEX_ICON_SYSTEM);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* Binds a listening socket on the given port. Returns the socket, or -1. */
static int bind_port(int type, int port) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0)
        return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = INADDR_ANY;
    a.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Binds the privileged ports with temporary root, then drops privileges before serving. */
static void *boot_thread(void *arg) {
    (void)arg;
    log_reset();
    logln("=== JDMO-JB " JDMO_JB_VERSION ": phone pairing ===");
    sceSysmoduleLoadModule(ORBIS_SYSMODULE_RANDOM);
    detect_self_ip();
    logf("console IP = %s", g_self_ip);

    struct jailbreak_backup jb;
    memset(&jb, 0, sizeof(jb));
    int jr = sys_sdk_jailbreak(&jb);

    int ds = bind_port(SOCK_DGRAM, DNS_PORT);
    int ls = bind_port(SOCK_STREAM, HTTPS_PORT);
    int hs = bind_port(SOCK_STREAM, HTTP_PORT);
    int ts = bind_port(SOCK_STREAM, DOT_PORT);

    sys_sdk_unjailbreak(&jb);
    /* Logged afterwards: the log file is not writable while the credentials are elevated. */
    logf("jailbreak %s", jr == 0 ? "OK" : "returned nonzero");
    logln(ds >= 0 ? "bind :53 OK" : "bind :53 FAILED");
    logln(ls >= 0 ? "bind :443 OK" : "bind :443 FAILED");
    logln(hs >= 0 ? "bind :80 OK" : "bind :80 FAILED (CA still reachable via FTP)");
    logln(ts >= 0 ? "bind :853 OK" : "bind :853 FAILED (iPhones need manual DNS)");
    logln("privileges dropped");

    if (unlink(OLD_CA_KEY_PATH) == 0)
        logln("removed the CA key left by an older version");
    unlink(OLD_MOBILECONF_PATH);

    if (ds < 0 || ls < 0) {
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
    g_tls_sock = ls;
    g_dot_sock = ts;
    g_dot_up = ts >= 0;
    pthread_create(&t, &det, tls_thread, NULL);
    if (hs >= 0)
        pthread_create(&t, &det, http_thread, (void *)(intptr_t)hs);
    pthread_attr_destroy(&det);
    logln("boot: servers launched");
    if (hs >= 0) {
        char msg[128];
        snprintf(msg, sizeof(msg), "Phone setup for Just Dance:\nhttp://%s", g_self_ip);
        notify(msg);
    }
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
