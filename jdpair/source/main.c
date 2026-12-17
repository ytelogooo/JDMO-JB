/*
 * jdpair - GoldHEN plugin: on-console redirect so the OFFICIAL Just Dance
 * Controller app pairs with this JDMO PS4, no PC in the loop.
 *
 *   DNS :53  -> answers prod.just-dance.com with THIS console's IP, forwards rest
 *   TLS :443 -> presents the cert the phone trusts, proxies /sessions/* to JDMO
 *   HTTP :80 -> serves THIS console's CA cert + an iOS .mobileconfig so the phone
 *               can install the trust anchor just by opening http://<console-ip>/
 *
 * Cert material is NOT compiled in. On first boot the plugin generates a CA +
 * leaf that are unique to THIS console, writes them to /data, and reuses them
 * afterwards. Nothing is shared between consoles, so the private key never
 * leaves this machine and no two installs trust the same key.
 *
 * Built as a proper GoldHEN plugin (crtprx.o, plugin_load entry). The game
 * process can't bind ports <1024, so we sys_sdk_jailbreak() to root, bind the
 * privileged ports, then drop privileges and serve. Status -> /data/jdpair.log.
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
#include "GoldHEN.h"          /* sys_sdk_jailbreak / unjailbreak */
#include <orbis/Random.h>     /* sceRandomGetRandomNumber (proven on this console) */
#include <orbis/Sysmodule.h>  /* sceSysmoduleLoadModule */

#include "mbedtls/ssl.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/rsa.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "mbedtls/asn1.h"
#include "mbedtls/base64.h"
#include "mbedtls/error.h"

attr_public const char *g_pluginName = "jdpair";
attr_public const char *g_pluginDesc = "JD Controller pairing redirect -> JDMO";
attr_public const char *g_pluginAuth = "c0lly";
attr_public uint32_t g_pluginVersion = 0x00000203;   /* 2.03: name reminder banner + default name JDMOPlayer */

/* ---- config ---- */
#define REDIRECT_HOST   "prod.just-dance.com"
#define ALT_HOST        "public-ubiservices.ubi.com"
#define JMCS_UPSTREAM   "jmcs-main.c0llydoll.com"
#define JMCS_PORT       443
#define DNS_UPSTREAM    "1.1.1.1"
#define DNS_PORT        53
#define HTTPS_PORT      443
#define HTTP_PORT       80
#define LOGPATH         "/data/jdpair.log"

/* cert material on /data. *_key.pem are PRIVATE and stay on this console. */
#define CA_CERT_PATH    "/data/jdpair_ca.pem"          /* public - install this on the phone */
#define CA_KEY_PATH     "/data/jdpair_ca_key.pem"      /* PRIVATE */
#define LEAF_CERT_PATH  "/data/jdpair_leaf.pem"
#define LEAF_KEY_PATH   "/data/jdpair_leaf_key.pem"
#define MOBILECONF_PATH "/data/jdpair_ca.mobileconfig"
#define NAMEPATH        "/data/jdmo_name.txt"   /* in-game name; npfix reads this at game launch */

/* Scope the generated CA to just-dance.com via an X.509 nameConstraints
   extension, so even this console's own root can't vouch for any other site.
   Set to 0 if a device refuses to install/trust a name-constrained root. */
#define JDPAIR_NAME_CONSTRAIN 1

static char g_self_ip[64] = "0.0.0.0";
static int  g_notified_pair = 0;

/* SceLibcInternal names errno's accessor differently (FreeBSD __error), so provide
   the glibc-style one mbedTLS was compiled against. mbedTLS only reads errno to
   report failures, so a process-wide slot is sufficient here. */
static int _jd_errno;
int *__errno_location(void) { return &_jd_errno; }

/* ---- raw-syscall logging (like jdmo_npfix; no stdio dependency) ---- */
static void logbuf(const char *s, int len){ int fd=open(LOGPATH,O_WRONLY|O_CREAT|O_APPEND,0777); if(fd>=0){ write(fd,s,len); close(fd);} }
static void logln(const char *s){ char b[600]; int n=0; while(s[n]&&n<590)b[n]=s[n],n++; b[n++]='\n'; logbuf(b,n); }
static void logf(const char *fmt, ...){ char b[600]; va_list ap; va_start(ap,fmt); int n=vsnprintf(b,sizeof(b)-2,fmt,ap); va_end(ap); if(n<0)return; if(n>(int)sizeof(b)-2)n=sizeof(b)-2; b[n++]='\n'; logbuf(b,n); }

/* ---- entropy: sceRandomGetRandomNumber (caps at 64 bytes/call) ---- */
static int ps4_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx; size_t off = 0;
    while (off < len) {
        size_t c = (len - off) > 64 ? 64 : (len - off);
        sceRandomGetRandomNumber(buf + off, c);
        off += c;
    }
    return 0;
}
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data; if (ps4_rng(NULL, output, len) != 0) return -1; *olen = len; return 0;
}

/* ---- tiny file helpers ---- */
static int read_file(const char *path, unsigned char *buf, size_t cap, size_t *outlen){
    int fd=open(path,O_RDONLY,0); if(fd<0) return -1;
    size_t n=0;
    for(;;){ if(n>=cap-1){ close(fd); return -1; } ssize_t r=read(fd,buf+n,cap-1-n); if(r<0){ close(fd); return -1; } if(r==0) break; n+=(size_t)r; }
    close(fd); buf[n]=0; if(outlen)*outlen=n; return 0;
}
static int write_file(const char *path, const unsigned char *buf, size_t len, int mode){
    int fd=open(path,O_WRONLY|O_CREAT|O_TRUNC,mode); if(fd<0) return -1;
    size_t off=0; while(off<len){ ssize_t w=write(fd,buf+off,len-off); if(w<=0){ close(fd); return -1; } off+=(size_t)w; }
    close(fd); return 0;
}

/* ================= TLS / cert state ========================================== */
static mbedtls_x509_crt     g_srvcrt;     /* leaf chain served to the phone */
static mbedtls_pk_context   g_srvkey;     /* leaf private key */
static mbedtls_ctr_drbg_context g_drbg;

/* ---- hex uuid (for the .mobileconfig payload identifiers) ---- */
static void rand_uuid(char *out /* >=37 */){
    unsigned char r[16]; ps4_rng(NULL, r, sizeof(r));
    r[6]=(r[6]&0x0f)|0x40; r[8]=(r[8]&0x3f)|0x80; /* v4 */
    static const char *hx="0123456789abcdef";
    int o=0;
    for(int i=0;i<16;i++){
        if(i==4||i==6||i==8||i==10) out[o++]='-';
        out[o++]=hx[r[i]>>4]; out[o++]=hx[r[i]&0xf];
    }
    out[o]=0;
}

/* Build an iOS/.mobileconfig that carries the CA (DER base64) so the phone can
   install it by tapping a link. (The trust toggle under Certificate Trust
   Settings still has to be flipped by hand -- iOS never automates that for a
   user-installed root.) Written to /data for the :80 server to serve. */
/* Build the .mobileconfig straight from the CA PEM's base64 body. We deliberately
   do NOT re-parse the CA with mbedTLS: its parser rejects our critical
   nameConstraints extension (openssl/iOS accept it fine), which used to make this
   step fail silently and leave /ca.mobileconfig 404ing. A PEM body already IS the
   base64 DER the profile needs, so we just strip the header/footer and newlines. */
static void build_mobileconfig_from_pem(const char *pem){
    static char b64[8192]; int b64len=0;
    const char *B="-----BEGIN CERTIFICATE-----"; const char *E="-----END CERTIFICATE-----";
    const char *s=strstr(pem,B); const char *f=s?strstr(s,E):(const char*)0;
    if(!s||!f){ logln("mobileconfig: no PEM body; skipping"); return; }
    s+=strlen(B);
    for(const char *p=s; p<f && b64len<(int)sizeof(b64)-1; p++){ char c=*p; if(c!='\r'&&c!='\n'&&c!=' '&&c!='\t') b64[b64len++]=c; }
    b64[b64len]=0;
    if(b64len<=0){ logln("mobileconfig: empty PEM body; skipping"); return; }
    char uuid1[40], uuid2[40]; rand_uuid(uuid1); rand_uuid(uuid2);
    static char xml[12288]; int n=0;
    n += snprintf(xml+n, sizeof(xml)-n,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>\n"
        "  <key>PayloadContent</key><array><dict>\n"
        "    <key>PayloadType</key><string>com.apple.security.root</string>\n"
        "    <key>PayloadVersion</key><integer>1</integer>\n"
        "    <key>PayloadIdentifier</key><string>com.jdmo.jdpair.ca</string>\n"
        "    <key>PayloadUUID</key><string>%s</string>\n"
        "    <key>PayloadDisplayName</key><string>JD Pairing CA</string>\n"
        "    <key>PayloadCertificateFileName</key><string>jdpair_ca.cer</string>\n"
        "    <key>PayloadContent</key><data>", uuid2);
    /* embed base64 cert (already base64; wrap into <data>) */
    if (n + (int)b64len < (int)sizeof(xml)-512){ memcpy(xml+n, b64, b64len); n += (int)b64len; }
    n += snprintf(xml+n, sizeof(xml)-n,
        "</data>\n"
        "  </dict></array>\n"
        "  <key>PayloadDisplayName</key><string>JD Pairing CA (this PS4)</string>\n"
        "  <key>PayloadIdentifier</key><string>com.jdmo.jdpair</string>\n"
        "  <key>PayloadType</key><string>Configuration</string>\n"
        "  <key>PayloadUUID</key><string>%s</string>\n"
        "  <key>PayloadVersion</key><integer>1</integer>\n"
        "</dict></plist>\n", uuid1);
    if (write_file(MOBILECONF_PATH, (const unsigned char*)xml, n, 0644)==0) logln("mobileconfig: written");
    else logln("mobileconfig: write FAILED");
}

/* ================= on-console certificate generation ========================= */
#if JDPAIR_NAME_CONSTRAIN
/* nameConstraints (OID 2.5.29.30 = 55 1d 1e), critical, permittedSubtrees one
   dNSName "just-dance.com". Hand-encoded DER (verified by TLV lengths):
     30 14                SEQUENCE (NameConstraints), len 20
       A0 12              [0] permittedSubtrees, len 18
         30 10            SEQUENCE (GeneralSubtree), len 16
           82 0E          [2] dNSName, len 14
             "just-dance.com"                                            */
static const unsigned char NC_OID[]  = { 0x55, 0x1d, 0x1e };
static const unsigned char NC_VAL[]  = {
    0x30,0x14, 0xA0,0x12, 0x30,0x10, 0x82,0x0E,
    'j','u','s','t','-','d','a','n','c','e','.','c','o','m'
};
#endif

static int gen_rsa_key(mbedtls_pk_context *key){
    int r = mbedtls_pk_setup(key, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
    if (r) return r;
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*key), mbedtls_ctr_drbg_random, &g_drbg, 2048, 65537);
}

/* write a finished crt context to PEM path */
static int write_crt_pem(mbedtls_x509write_cert *crt, const char *path, int mode){
    static unsigned char pem[4096];
    int r = mbedtls_x509write_crt_pem(crt, pem, sizeof(pem), mbedtls_ctr_drbg_random, &g_drbg);
    if (r) return r;
    return write_file(path, pem, strlen((char*)pem), mode);
}
static int write_key_pem(mbedtls_pk_context *key, const char *path, int mode){
    static unsigned char pem[4096];
    int r = mbedtls_pk_write_key_pem(key, pem, sizeof(pem));
    if (r) return r;
    return write_file(path, pem, strlen((char*)pem), mode);
}

static void set_random_serial(mbedtls_x509write_cert *crt){
    unsigned char s[16]; ps4_rng(NULL, s, sizeof(s)); s[0] &= 0x7f; if(s[0]==0) s[0]=1;
    mbedtls_x509write_crt_set_serial_raw(crt, s, sizeof(s));
}

/* Generate a fresh CA + leaf unique to this console and persist all of it. */
static int generate_certs(void){
    int ok = -1;
    mbedtls_pk_context ca_key, leaf_key;
    mbedtls_x509write_cert ca, leaf;
    mbedtls_pk_init(&ca_key); mbedtls_pk_init(&leaf_key);
    mbedtls_x509write_crt_init(&ca); mbedtls_x509write_crt_init(&leaf);

    logln("certs: generating per-console CA + leaf (one-time, ~a few seconds)...");
    if (gen_rsa_key(&ca_key)   != 0) { logln("certs: CA keygen FAILED");   goto done; }
    if (gen_rsa_key(&leaf_key) != 0) { logln("certs: leaf keygen FAILED"); goto done; }

    /* ---- CA (self-signed) ---- */
    mbedtls_x509write_crt_set_version(&ca, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&ca, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&ca, &ca_key);
    mbedtls_x509write_crt_set_issuer_key(&ca, &ca_key);
    if (mbedtls_x509write_crt_set_subject_name(&ca, "CN=JD Pairing CA,O=JDMO-JB") != 0) { logln("certs: CA subject FAILED"); goto done; }
    if (mbedtls_x509write_crt_set_issuer_name (&ca, "CN=JD Pairing CA,O=JDMO-JB") != 0) { logln("certs: CA issuer FAILED");  goto done; }
    set_random_serial(&ca);
    mbedtls_x509write_crt_set_validity(&ca, "20200101000000", "20450101000000");
    mbedtls_x509write_crt_set_basic_constraints(&ca, 1, 0);
    mbedtls_x509write_crt_set_key_usage(&ca, MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN);
    mbedtls_x509write_crt_set_subject_key_identifier(&ca);
    mbedtls_x509write_crt_set_authority_key_identifier(&ca);
#if JDPAIR_NAME_CONSTRAIN
    if (mbedtls_x509write_crt_set_extension(&ca, (const char*)NC_OID, sizeof(NC_OID), 1,
                                            NC_VAL, sizeof(NC_VAL)) != 0) logln("certs: nameConstraints FAILED (continuing)");
#endif

    /* ---- leaf (prod.just-dance.com), signed by the CA ---- */
    mbedtls_x509write_crt_set_version(&leaf, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&leaf, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&leaf, &leaf_key);
    mbedtls_x509write_crt_set_issuer_key(&leaf, &ca_key);          /* signed by CA */
    if (mbedtls_x509write_crt_set_subject_name(&leaf, "CN=prod.just-dance.com,O=Ubisoft") != 0) { logln("certs: leaf subject FAILED"); goto done; }
    if (mbedtls_x509write_crt_set_issuer_name (&leaf, "CN=JD Pairing CA,O=JDMO-JB") != 0) { logln("certs: leaf issuer FAILED"); goto done; }
    set_random_serial(&leaf);
    mbedtls_x509write_crt_set_validity(&leaf, "20200101000000", "20400101000000");
    mbedtls_x509write_crt_set_basic_constraints(&leaf, 0, 0);
    mbedtls_x509write_crt_set_key_usage(&leaf, MBEDTLS_X509_KU_DIGITAL_SIGNATURE | MBEDTLS_X509_KU_KEY_ENCIPHERMENT);
    mbedtls_x509write_crt_set_subject_key_identifier(&leaf);
    mbedtls_x509write_crt_set_authority_key_identifier(&leaf);
    { mbedtls_asn1_sequence eku; memset(&eku,0,sizeof(eku));
      eku.buf.tag = MBEDTLS_ASN1_OID;
      eku.buf.p   = (unsigned char*)MBEDTLS_OID_SERVER_AUTH;
      eku.buf.len = sizeof(MBEDTLS_OID_SERVER_AUTH) - 1;
      eku.next = NULL;
      mbedtls_x509write_crt_set_ext_key_usage(&leaf, &eku); }
    { mbedtls_x509_san_list s0, s1; memset(&s0,0,sizeof(s0)); memset(&s1,0,sizeof(s1));
      s0.node.type = MBEDTLS_X509_SAN_DNS_NAME;
      s0.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
      s0.node.san.unstructured_name.p   = (unsigned char*)REDIRECT_HOST;
      s0.node.san.unstructured_name.len = strlen(REDIRECT_HOST);
      s0.next = &s1;
      s1.node.type = MBEDTLS_X509_SAN_DNS_NAME;
      s1.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
      s1.node.san.unstructured_name.p   = (unsigned char*)ALT_HOST;
      s1.node.san.unstructured_name.len = strlen(ALT_HOST);
      s1.next = NULL;
      if (mbedtls_x509write_crt_set_subject_alternative_name(&leaf, &s0) != 0) { logln("certs: leaf SAN FAILED"); goto done; } }

    /* ---- persist (keys 0600, public cert 0644) ---- */
    if (write_key_pem(&ca_key,   CA_KEY_PATH,    0600) != 0) { logln("certs: write CA key FAILED");   goto done; }
    if (write_crt_pem(&ca,       CA_CERT_PATH,   0644) != 0) { logln("certs: write CA cert FAILED");  goto done; }
    if (write_key_pem(&leaf_key, LEAF_KEY_PATH,  0600) != 0) { logln("certs: write leaf key FAILED"); goto done; }
    if (write_crt_pem(&leaf,     LEAF_CERT_PATH, 0644) != 0) { logln("certs: write leaf cert FAILED");goto done; }
    logln("certs: generated and saved to /data (install /data/jdpair_ca.pem on the phone)");
    ok = 0;
done:
    mbedtls_x509write_crt_free(&ca); mbedtls_x509write_crt_free(&leaf);
    mbedtls_pk_free(&ca_key); mbedtls_pk_free(&leaf_key);
    return ok;
}

/* Load leaf cert+key from /data into the live TLS state. Returns 0 on success. */
static int load_leaf(void){
    static unsigned char cbuf[8192], kbuf[8192]; size_t clen=0, klen=0;
    if (read_file(LEAF_CERT_PATH, cbuf, sizeof(cbuf), &clen) != 0) return -1;
    if (read_file(LEAF_KEY_PATH,  kbuf, sizeof(kbuf), &klen) != 0) return -1;
    if (mbedtls_x509_crt_parse(&g_srvcrt, cbuf, clen+1) != 0) { logln("certs: leaf cert parse FAILED"); return -1; }
    if (mbedtls_pk_parse_key(&g_srvkey, kbuf, klen+1, NULL, 0, mbedtls_ctr_drbg_random, &g_drbg) != 0) { logln("certs: leaf key parse FAILED"); return -1; }
    return 0;
}

/* Make sure a usable leaf is loaded and the CA + mobileconfig are on /data.
   Generates once if nothing is there yet. */
static int ensure_certs(void){
    mbedtls_x509_crt_init(&g_srvcrt); mbedtls_pk_init(&g_srvkey);

    if (load_leaf() != 0) {
        logln("certs: none found (or unreadable) -> generating");
        mbedtls_x509_crt_free(&g_srvcrt); mbedtls_pk_free(&g_srvkey);
        mbedtls_x509_crt_init(&g_srvcrt); mbedtls_pk_init(&g_srvkey);
        if (generate_certs() != 0) return -1;
        if (load_leaf() != 0)      return -1;
    } else {
        logln("certs: loaded existing leaf from /data");
    }

    /* (Re)build the .mobileconfig from the CA PEM so :80 can serve it. */
    { static unsigned char cabuf[8192]; size_t calen=0;
      if (read_file(CA_CERT_PATH, cabuf, sizeof(cabuf), &calen)==0)
          build_mobileconfig_from_pem((const char*)cabuf);
      else logln("mobileconfig: CA cert unreadable; skipping"); }
    return 0;
}

/* ================= tiny DNS resolver (A record over UDP) ====================== */
static int resolve_host(const char *host, char *ipout, int ipcap) {
    unsigned char q[512]; int n = 0;
    q[n++]=0x12; q[n++]=0x34; q[n++]=0x01; q[n++]=0x00; q[n++]=0; q[n++]=1;
    q[n++]=0; q[n++]=0; q[n++]=0; q[n++]=0; q[n++]=0; q[n++]=0;
    const char *p = host;
    while (*p) { const char *dot = strchr(p, '.'); int l = dot ? (int)(dot - p) : (int)strlen(p);
        if (l <= 0 || l > 63) return -1; q[n++] = l; memcpy(q + n, p, l); n += l; if (!dot) break; p = dot + 1; }
    q[n++]=0; q[n++]=0; q[n++]=1; q[n++]=0; q[n++]=1;
    int s = socket(AF_INET, SOCK_DGRAM, 0); if (s < 0) return -1;
    struct timeval tv = { 5, 0 }; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in up; memset(&up,0,sizeof(up));
    up.sin_family=AF_INET; up.sin_port=htons(53); up.sin_addr.s_addr=inet_addr(DNS_UPSTREAM);
    if (sendto(s, q, n, 0, (struct sockaddr*)&up, sizeof(up)) < 0) { close(s); return -1; }
    unsigned char r[1024]; int rn = recv(s, r, sizeof(r), 0); close(s);
    if (rn < 12) return -1; int anc = (r[6]<<8)|r[7]; if (anc < 1) return -1;
    int i = 12; while (i < rn && r[i]) i += 1 + r[i]; i += 1 + 4;
    for (int a=0; a<anc && i+12<=rn; a++) {
        if ((r[i]&0xc0)==0xc0) i+=2; else { while (i<rn && r[i]) i+=1+r[i]; i+=1; }
        int type=(r[i]<<8)|r[i+1]; int rdl=(r[i+8]<<8)|r[i+9]; int rd=i+10;
        if (type==1 && rdl==4 && rd+4<=rn) { snprintf(ipout, ipcap, "%u.%u.%u.%u", r[rd],r[rd+1],r[rd+2],r[rd+3]); return 0; }
        i = rd + rdl;
    }
    return -1;
}

/* ================= DNS server ================================================= */
static int dns_qname(const unsigned char *msg, int len, char *out, int outsz) {
    int i=12,o=0; if (len<12) return -1;
    while (i<len && msg[i]) { int l=msg[i++]; if (l<0||i+l>len||o+l+1>=outsz) return -1;
        if (o) out[o++]='.'; for (int k=0;k<l;k++){ char c=msg[i++]; out[o++]=(c>='A'&&c<='Z')?c+32:c; } }
    out[o]=0; return i<len?i:-1;
}
static int dns_is_A(const unsigned char *msg, int len, int t){ if(t<0||t+3>len)return 0; return ((msg[t+1]<<8)|msg[t+2])==1; }
static int dns_build_A(const unsigned char *q, int t, const char *ip, unsigned char *out) {
    int n=0; memcpy(out,q,2); n=2; out[n++]=0x81;out[n++]=0x80;out[n++]=0;out[n++]=1;out[n++]=0;out[n++]=1;
    out[n++]=0;out[n++]=0;out[n++]=0;out[n++]=0; int qend=t+1+4; memcpy(out+n,q+12,qend-12); n+=(qend-12);
    out[n++]=0xc0;out[n++]=0x0c;out[n++]=0;out[n++]=1;out[n++]=0;out[n++]=1;out[n++]=0;out[n++]=0;out[n++]=0;out[n++]=0x3c;out[n++]=0;out[n++]=4;
    unsigned int a,b,c,d; sscanf(ip,"%u.%u.%u.%u",&a,&b,&c,&d); out[n++]=a;out[n++]=b;out[n++]=c;out[n++]=d; return n;
}
static void *dns_thread(void *arg) {
    int s = (int)(intptr_t)arg;
    logf("dns: up on :53 (redirect %s -> %s)", REDIRECT_HOST, g_self_ip);
    unsigned char q[2048], r[2048];
    for (;;) {
        struct sockaddr_in cli; socklen_t cl=sizeof(cli);
        int n = recvfrom(s, q, sizeof(q), 0, (struct sockaddr*)&cli, &cl);
        if (n <= 0) continue;
        char name[256]; int t = dns_qname(q, n, name, sizeof(name));
        if (t>0 && strcmp(name, REDIRECT_HOST)==0 && dns_is_A(q,n,t)) {
            int rn = dns_build_A(q, t, g_self_ip, r); sendto(s, r, rn, 0, (struct sockaddr*)&cli, cl);
            logf("dns: %s -> %s", name, g_self_ip);
        } else {
            int u = socket(AF_INET, SOCK_DGRAM, 0); if (u<0) continue;
            struct timeval tv={4,0}; setsockopt(u,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
            struct sockaddr_in up; memset(&up,0,sizeof(up)); up.sin_family=AF_INET; up.sin_port=htons(53); up.sin_addr.s_addr=inet_addr(DNS_UPSTREAM);
            sendto(u, q, n, 0, (struct sockaddr*)&up, sizeof(up));
            int rn = recv(u, r, sizeof(r), 0); if (rn>0) sendto(s, r, rn, 0, (struct sockaddr*)&cli, cl); close(u);
        }
    }
}

/* ================= HTTP :80 - serve the CA so the phone can install it ======== */
static void http_send_file(int cfd, const char *ctype, const char *path){
    static unsigned char fb[16384]; size_t fl=0;
    if (read_file(path, fb, sizeof(fb), &fl) != 0) {
        const char *nf="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send(cfd, nf, strlen(nf), 0); return;
    }
    char hdr[256]; int hn=snprintf(hdr,sizeof(hdr),
        "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",ctype,(int)fl);
    send(cfd, hdr, hn, 0); send(cfd, fb, fl, 0);
}
static void http_send_html(int cfd, const char *body){
    char hdr[160]; int hn=snprintf(hdr,sizeof(hdr),
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",(int)strlen(body));
    send(cfd, hdr, hn, 0); send(cfd, body, strlen(body), 0);
}
static int hexv(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10; return -1; }
/* keep only PSN-legal online-ID chars (alnum, '-', '_'), stop at whitespace, clamp to 16 */
static int sanitize_name(const char *in, char *out /* >=17 */){
    int o=0; for(int i=0; in[i] && o<16; i++){ char c=in[i];
        if(c==' '||c=='\t'||c=='\r'||c=='\n') break;
        int ok=(c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_';
        if(ok) out[o++]=c; }
    out[o]=0; return o;
}

static const char *HTML_HEAD =
    "<!doctype html><meta name=viewport content=\"width=device-width,initial-scale=1\">"
    "<title>JD Pairing</title><body style=\"font-family:-apple-system,system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5\">";

#define DEFAULT_NAME "JDMOPlayer"   /* keep in sync with jdmo_npfix FAKE_ONLINE_ID */

/* true if the user has saved a real in-game name (file present with usable chars) */
static int name_is_set(char *out /* >=17, may be NULL */){
    char raw[64]={0}; size_t cl=0;
    if(read_file(NAMEPATH,(unsigned char*)raw,sizeof(raw),&cl)!=0){ if(out)out[0]=0; return 0; }
    char cur[17]; int o=sanitize_name(raw,cur);
    if(out){ for(int i=0;i<17;i++) out[i]=cur[i]; }
    return o>0;
}

/* warning banner prompting the user to pick a name; empty string once one is set */
static const char *NAME_REMINDER =
    "<p style=\"background:#fff3cd;border:1px solid #ffe69c;border-radius:.5rem;padding:.6rem .8rem;color:#664d03;margin:.5rem 0\">"
    "\xE2\x9A\xA0 You haven't set a name yet \xE2\x80\x94 you'll show up as <b>" DEFAULT_NAME "</b> on the scoreboard, "
    "same as everyone else who skipped this. Pick your own below so friends can tell you apart.</p>";

static void http_handle(int cfd){
    char req[1024]; int n=recv(cfd, req, sizeof(req)-1, 0); if(n<=0){ close(cfd); return; } req[n]=0;
    /* first line: METHOD PATH ... */
    char path[256]={0}; { char *sp=strchr(req,' '); if(sp){ char *sp2=strchr(sp+1,' '); int l=sp2?(int)(sp2-(sp+1)):0; if(l>0&&l<(int)sizeof(path)){ memcpy(path,sp+1,l); path[l]=0; } } }
    logf("http: GET %s", path);
    if (strncmp(path,"/ca.pem",7)==0 || strncmp(path,"/jdpair_ca.pem",14)==0 || strncmp(path,"/ca.cer",7)==0) {
        http_send_file(cfd, "application/x-x509-ca-cert", CA_CERT_PATH);
    } else if (strncmp(path,"/ca.mobileconfig",16)==0 || strncmp(path,"/jdpair.mobileconfig",20)==0) {
        /* if the profile file is missing (e.g. old cert, or deleted), rebuild it
           from the CA PEM before serving, so this never 404s into "Invalid Profile" */
        { int fd=open(MOBILECONF_PATH,O_RDONLY,0); if(fd>=0) close(fd); else {
            static unsigned char cab[8192]; size_t cl=0;
            if (read_file(CA_CERT_PATH, cab, sizeof(cab), &cl)==0) build_mobileconfig_from_pem((const char*)cab); } }
        http_send_file(cfd, "application/x-apple-aspen-config", MOBILECONF_PATH);
    } else if (strncmp(path,"/name",5)==0) {
        /* find the n= query value, if any */
        char *q=strchr(path,'?'); char *nval=NULL;
        for(char *p=q?q+1:(char*)0; p && *p; ){ if(strncmp(p,"n=",2)==0){ nval=p+2; break; } char *a=strchr(p,'&'); if(!a) break; p=a+1; }
        if (nval) {
            /* url-decode (%XX and '+'), then sanitize */
            char enc[128]; int ei=0; for(char *p=nval; *p && *p!='&' && ei<(int)sizeof(enc)-1; p++) enc[ei++]=*p; enc[ei]=0;
            char dec[128]; int di=0;
            for(int i=0; enc[i] && di<(int)sizeof(dec)-1; i++){
                if(enc[i]=='+') dec[di++]=' ';
                else if(enc[i]=='%'){ int hi=hexv(enc[i+1]); int lo=hi<0?-1:hexv(enc[i+2]); if(hi>=0&&lo>=0){ dec[di++]=(char)(hi*16+lo); i+=2; } else dec[di++]='%'; }
                else dec[di++]=enc[i];
            }
            dec[di]=0;
            char nm[17]; int o=sanitize_name(dec, nm);
            if (o>0) {
                write_file(NAMEPATH, (const unsigned char*)nm, o, 0644);
                logf("http: in-game name set -> %s", nm);
                char body[640]; snprintf(body,sizeof(body),
                    "%s<h2>Saved \xE2\x9C\x93</h2><p>Your in-game name is now <b>%s</b>.</p>"
                    "<p><b>Relaunch Just Dance</b> for it to take effect.</p><p><a href=\"/name\">change it</a> &middot; <a href=\"/\">home</a></p>",
                    HTML_HEAD, nm);
                http_send_html(cfd, body);
            } else {
                char body[512]; snprintf(body,sizeof(body),
                    "%s<p>That name had no usable characters (letters, numbers, - or _). <a href=\"/name\">Try again</a>.</p>", HTML_HEAD);
                http_send_html(cfd, body);
            }
        } else {
            /* show the form, prefilled with the current name if one is set */
            char cur[17]; int have=name_is_set(cur);
            char body[1400]; snprintf(body,sizeof(body),
                "%s%s<h2>Set your in-game name</h2>"
                "<form action=\"/name\" method=\"get\">"
                "<input name=\"n\" maxlength=\"16\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\" value=\"%s\" placeholder=\"your name\" style=\"font-size:1.1rem;padding:.4rem\">"
                " <button type=\"submit\" style=\"font-size:1.1rem;padding:.4rem .8rem\">Save</button></form>"
                "<p style=\"color:#666;font-size:.9em\">Up to 16 characters: letters, numbers, - and _. Relaunch Just Dance for a change to take effect. "
                "(You can also set it by FTP'ing the name into <code>/data/jdmo_name.txt</code>.)</p>"
                "<p><a href=\"/\">&larr; back</a></p>", HTML_HEAD, have?"":NAME_REMINDER, have?cur:"");
            http_send_html(cfd, body);
        }
    } else {
        int have=name_is_set(NULL);
        char body[2048]; snprintf(body,sizeof(body),
            "<!doctype html><meta name=viewport content=\"width=device-width,initial-scale=1\">"
            "<title>JD Pairing</title><body style=\"font-family:-apple-system,system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5\">"
            "<h2>JD Pairing</h2>"
            "<h3>1. Install this console's certificate</h3>"
            "<p><b>iPhone / iPad:</b> tap <a href=\"/ca.mobileconfig\">Install profile</a>, "
            "then open <b>Settings &rsaquo; General &rsaquo; VPN &amp; Device Management</b> and install \xE2\x80\x9CJD Pairing CA\xE2\x80\x9D. "
            "Finally turn it on in <b>Settings &rsaquo; General &rsaquo; About &rsaquo; Certificate Trust Settings</b>.</p>"
            "<p><b>Android / other:</b> download <a href=\"/ca.pem\">the certificate</a> and install it as a CA certificate "
            "(Settings &rsaquo; Security &rsaquo; Encryption &amp; credentials &rsaquo; Install a certificate &rsaquo; CA certificate).</p>"
            "<p style=\"color:#666;font-size:.9em\">This certificate is unique to this console and only vouches for Just Dance pairing traffic.</p>"
            "<h3>2. Set your in-game name</h3>"
            "%s"
            "<p><a href=\"/name\">%s</a>.</p>",
            have?"":NAME_REMINDER,
            have?"Change the name shown on the JDMO scoreboard":"Choose the name shown on the JDMO scoreboard");
        http_send_html(cfd, body);
    }
    close(cfd);
}
static void *http_thread(void *arg){
    int ls=(int)(intptr_t)arg;
    if (listen(ls, 8) < 0) { logln("http: listen failed"); return NULL; }
    logln("http: up on :80 (open http://<console-ip>/ on the phone)");
    for(;;){ struct sockaddr_in cli; socklen_t cl=sizeof(cli); int cfd=accept(ls,(struct sockaddr*)&cli,&cl); if(cfd<0)continue; http_handle(cfd); }
}

/* ================= TLS server ================================================= */
/* sockets are blocking, so no EAGAIN path is needed (avoids libc errno symbol) */
static int bio_send(void *ctx, const unsigned char *buf, size_t len) { int fd=(int)(intptr_t)ctx; ssize_t n=send(fd,buf,len,0);
    return (n<0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n; }
static int bio_recv(void *ctx, unsigned char *buf, size_t len) { int fd=(int)(intptr_t)ctx; ssize_t n=recv(fd,buf,len,0);
    return (n<0) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n; }

static int proxy_to_jmcs(const char *req, int reqlen, char *resp, int respcap) {
    char ip[64]; if (resolve_host(JMCS_UPSTREAM, ip, sizeof(ip)) != 0) { logln("proxy: resolve JDMO failed"); return -1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd<0) return -1;
    struct timeval tv = { 8, 0 }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); /* safety net so a quiet JDMO can't hang us */
    struct sockaddr_in a; memset(&a,0,sizeof(a)); a.sin_family=AF_INET; a.sin_port=htons(JMCS_PORT); a.sin_addr.s_addr=inet_addr(ip);
    if (connect(fd,(struct sockaddr*)&a,sizeof(a))<0){ logln("proxy: connect JDMO failed"); close(fd); return -1; }
    mbedtls_ssl_context ssl; mbedtls_ssl_config conf; mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    int ret=-1, total=0;
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_setup(&ssl,&conf); mbedtls_ssl_set_hostname(&ssl, JMCS_UPSTREAM);
    mbedtls_ssl_set_bio(&ssl,(void*)(intptr_t)fd,bio_send,bio_recv,NULL);
    if (mbedtls_ssl_handshake(&ssl)!=0){ logln("proxy: JDMO handshake failed"); goto done; }
    { int off=0; while(off<reqlen){ int w=mbedtls_ssl_write(&ssl,(const unsigned char*)req+off,reqlen-off);
        if(w==MBEDTLS_ERR_SSL_WANT_READ||w==MBEDTLS_ERR_SSL_WANT_WRITE)continue; if(w<=0)goto done; off+=w; } }
    for(;;){ int rd=mbedtls_ssl_read(&ssl,(unsigned char*)resp+total,respcap-1-total);
        if(rd==MBEDTLS_ERR_SSL_WANT_READ||rd==MBEDTLS_ERR_SSL_WANT_WRITE)continue; if(rd<=0)break; total+=rd; if(total>=respcap-1)break; }
    resp[total]=0; ret=total;
done:
    mbedtls_ssl_close_notify(&ssl); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf); close(fd); return ret;
}

static void handle_client(int cfd) {
    mbedtls_ssl_context ssl; mbedtls_ssl_config conf; mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_own_cert(&conf, &g_srvcrt, &g_srvkey);
    mbedtls_ssl_setup(&ssl,&conf); mbedtls_ssl_set_bio(&ssl,(void*)(intptr_t)cfd,bio_send,bio_recv,NULL);
    if (mbedtls_ssl_handshake(&ssl)!=0){ logln("tls: client handshake failed"); goto done; }

    /* --- read request headers (keep reading until we have the blank line) --- */
    static char req[16384]; int rlen=0; char *he=NULL;
    for(;;){ int rd=mbedtls_ssl_read(&ssl,(unsigned char*)req+rlen,sizeof(req)-1-rlen);
        if(rd==MBEDTLS_ERR_SSL_WANT_READ||rd==MBEDTLS_ERR_SSL_WANT_WRITE)continue; if(rd<=0)goto done;
        rlen+=rd; req[rlen]=0; he=strstr(req,"\r\n\r\n"); if(he)break; if(rlen>=(int)sizeof(req)-1)break; }
    if(!he){ logln("tls: no header end"); goto done; }
    { char *nl=strstr(req,"\r\n"); int L=nl?(int)(nl-req):0; if(L>200)L=200; char line[220]; memcpy(line,req,L); line[L]=0; logf("tls: %s", line); }

    int hdrlen = (int)(he - req) + 4;
    /* --- parse Content-Length and read the rest of the body if needed --- */
    int clen = 0; { char *cl=req; while(cl && cl<he){ if(strncasecmp(cl,"Content-Length:",15)==0){ clen=atoi(cl+15); break; } char *e2=strstr(cl,"\r\n"); if(!e2||e2>=he)break; cl=e2+2; } }
    int havebody = rlen - hdrlen;
    while(clen>0 && havebody<clen && rlen<(int)sizeof(req)-1){
        int rd=mbedtls_ssl_read(&ssl,(unsigned char*)req+rlen,sizeof(req)-1-rlen);
        if(rd==MBEDTLS_ERR_SSL_WANT_READ||rd==MBEDTLS_ERR_SSL_WANT_WRITE)continue; if(rd<=0)break;
        rlen+=rd; havebody=rlen-hdrlen;
    }

    static char resp[32768];
    if (strstr(req,"/sessions/")) {
        /* rebuild request: rewrite Host -> JDMO, force Connection: close, keep the rest + body */
        static char fwd[16384]; int fn=0; char *p=req;
        while(p<he && fn<(int)sizeof(fwd)-256){ char *eol=strstr(p,"\r\n"); int l2=(int)(eol-p);
            if(strncasecmp(p,"Host:",5)==0)       fn+=snprintf(fwd+fn,sizeof(fwd)-fn,"Host: %s\r\n",JMCS_UPSTREAM);
            else if(strncasecmp(p,"Connection:",11)==0) { /* drop; we add our own */ }
            else if(strncasecmp(p,"Accept-Encoding:",16)==0) { /* drop: force plain (uncompressed) JSON back */ }
            else if(strncasecmp(p,"TE:",3)==0) { /* drop */ }
            else { if(l2>0){ memcpy(fwd+fn,p,l2); fn+=l2; } fwd[fn++]='\r'; fwd[fn++]='\n'; }
            p=eol+2;
        }
        fn+=snprintf(fwd+fn,sizeof(fwd)-fn,"Connection: close\r\n\r\n");
        int blen = rlen - hdrlen; if(blen>0 && fn+blen<(int)sizeof(fwd)){ memcpy(fwd+fn,req+hdrlen,blen); fn+=blen; }
        int rn=proxy_to_jmcs(fwd,fn,resp,sizeof(resp));
        if(rn>0){
            resp[rn<(int)sizeof(resp)?rn:(int)sizeof(resp)-1]=0;
            /* isolate JDMO's body (assume Content-Length framing; we stripped gzip) */
            char *rb = strstr(resp, "\r\n\r\n"); char *body = rb ? rb+4 : resp;
            int bodylen = rn - (int)(body - resp); if (bodylen<0) bodylen=0;
            /* rewrite "pairingUrl":"..." -> https://<console>:8080 so the phone connects to THIS PS4 */
            static char nb[16384]; int nl=0; int rewrote=0;
            char *k = strstr(body, "\"pairingUrl\"");
            if (k && k < body+bodylen) {
                char *colon = strchr(k, ':'); char *q1 = colon?strchr(colon,'\"'):NULL; char *q2 = q1?strchr(q1+1,'\"'):NULL;
                if (q1 && q2 && q2 < body+bodylen) {
                    int pre=(int)(q1+1-body); if(pre>0){ memcpy(nb,body,pre); nl=pre; }
                    nl += snprintf(nb+nl, sizeof(nb)-nl, "https://%s:8080", g_self_ip);
                    int suf = bodylen - (int)(q2-body); if(suf>0 && nl+suf<(int)sizeof(nb)){ memcpy(nb+nl,q2,suf); nl+=suf; }
                    nb[nl]=0; rewrote=1; logf("tls: rewrote pairingUrl -> https://%s:8080", g_self_ip);
                }
            }
            if (!rewrote){ nl=bodylen<(int)sizeof(nb)-1?bodylen:(int)sizeof(nb)-1; memcpy(nb,body,nl); nb[nl]=0; }
            /* Always answer the phone 200 OK (the proven PC redirect did this; the app keys
               on the HTTP status, not JDMO's error body). */
            static char out[20000]; int ol=snprintf(out,sizeof(out),"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",nl);
            if (ol+nl<(int)sizeof(out)){ memcpy(out+ol,nb,nl); ol+=nl; }
            int off=0; while(off<ol){ int w=mbedtls_ssl_write(&ssl,(const unsigned char*)out+off,ol-off); if(w==MBEDTLS_ERR_SSL_WANT_READ||w==MBEDTLS_ERR_SSL_WANT_WRITE)continue; if(w<=0)break; off+=w; }
            if(!g_notified_pair){ g_notified_pair=1; logln("*** PAIRING RELAYED TO JDMO ***"); }
        }
        else { const char *e="HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; mbedtls_ssl_write(&ssl,(const unsigned char*)e,strlen(e)); logln("tls: proxy FAILED"); }
    } else { const char *ok="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"; mbedtls_ssl_write(&ssl,(const unsigned char*)ok,strlen(ok)); }
done:
    mbedtls_ssl_close_notify(&ssl); mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf); close(cfd);
}
static void *https_thread(void *arg) {
    int ls = (int)(intptr_t)arg;
    if (listen(ls, 8) < 0) { logln("tls: listen failed"); return NULL; }
    logln("tls: up on :443 - ready!");
    for(;;){ struct sockaddr_in cli; socklen_t cl=sizeof(cli); int cfd=accept(ls,(struct sockaddr*)&cli,&cl); if(cfd<0)continue; handle_client(cfd); }
}

/* ================= startup ==================================================== */
static void detect_self_ip(void) {
    int s=socket(AF_INET,SOCK_DGRAM,0); if(s<0)return;
    struct sockaddr_in a; memset(&a,0,sizeof(a)); a.sin_family=AF_INET; a.sin_port=htons(53); a.sin_addr.s_addr=inet_addr(DNS_UPSTREAM);
    if(connect(s,(struct sockaddr*)&a,sizeof(a))==0){ struct sockaddr_in me; socklen_t ml=sizeof(me);
        if(getsockname(s,(struct sockaddr*)&me,&ml)==0) inet_ntop(AF_INET,&me.sin_addr,g_self_ip,sizeof(g_self_ip)); }
    close(s);
}

static void *boot_thread(void *arg) {
    (void)arg;
    logln("=== jdpair plugin starting (v2.03) ===");
    sceSysmoduleLoadModule(ORBIS_SYSMODULE_RANDOM);   /* so sceRandomGetRandomNumber works */
    detect_self_ip();
    logf("console IP = %s", g_self_ip);

    /* Escalate to root so we can bind the privileged ports, bind all, then drop. */
    struct jailbreak_backup jb; memset(&jb,0,sizeof(jb));
    int jr = sys_sdk_jailbreak(&jb);
    logf("jailbreak %s", jr==0?"OK":"returned nonzero");

    int yes = 1;
    int ds = socket(AF_INET, SOCK_DGRAM, 0);
    if (ds>=0) setsockopt(ds, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in da; memset(&da,0,sizeof(da)); da.sin_family=AF_INET; da.sin_addr.s_addr=INADDR_ANY; da.sin_port=htons(DNS_PORT);
    int dbind = (ds>=0) ? bind(ds,(struct sockaddr*)&da,sizeof(da)) : -1;
    logln(dbind==0 ? "bind :53 OK" : "bind :53 FAILED");

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls>=0) setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in la; memset(&la,0,sizeof(la)); la.sin_family=AF_INET; la.sin_addr.s_addr=INADDR_ANY; la.sin_port=htons(HTTPS_PORT);
    int lbind = (ls>=0) ? bind(ls,(struct sockaddr*)&la,sizeof(la)) : -1;
    logln(lbind==0 ? "bind :443 OK" : "bind :443 FAILED");

    int hs = socket(AF_INET, SOCK_STREAM, 0);
    if (hs>=0) setsockopt(hs, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in ha; memset(&ha,0,sizeof(ha)); ha.sin_family=AF_INET; ha.sin_addr.s_addr=INADDR_ANY; ha.sin_port=htons(HTTP_PORT);
    int hbind = (hs>=0) ? bind(hs,(struct sockaddr*)&ha,sizeof(ha)) : -1;
    logln(hbind==0 ? "bind :80 OK" : "bind :80 FAILED (CA still reachable via FTP)");

    sys_sdk_unjailbreak(&jb);
    logln("privileges dropped");

    if (dbind!=0 || lbind!=0) { logln("FATAL: could not bind :53/:443; aborting"); return NULL; }

    mbedtls_ctr_drbg_init(&g_drbg);
    if (mbedtls_ctr_drbg_seed(&g_drbg, ps4_rng, NULL, (const unsigned char*)"jdpair", 6) != 0) { logln("drbg seed FAILED"); return NULL; }

    if (ensure_certs() != 0) { logln("FATAL: no usable certificate; aborting"); return NULL; }

    pthread_attr_t det; pthread_attr_init(&det); pthread_attr_setdetachstate(&det, PTHREAD_CREATE_DETACHED);
    pthread_t t1, t2, t3;
    pthread_create(&t1, &det, dns_thread,  (void*)(intptr_t)ds);
    pthread_create(&t2, &det, https_thread,(void*)(intptr_t)ls);
    if (hbind==0) pthread_create(&t3, &det, http_thread, (void*)(intptr_t)hs);
    pthread_attr_destroy(&det);
    logln("boot: servers launched");
    return NULL;
}

int32_t attr_public plugin_load(int32_t argc, const char *argv[]) {
    (void)argc; (void)argv;
    logln("=== jdpair plugin_load ===");
    pthread_attr_t det; pthread_attr_init(&det); pthread_attr_setdetachstate(&det, PTHREAD_CREATE_DETACHED);
    pthread_t b; pthread_create(&b, &det, boot_thread, NULL); pthread_attr_destroy(&det);
    return 0;
}
int32_t attr_public plugin_unload(int32_t argc, const char *argv[]) { (void)argc;(void)argv; return 0; }
s32 attr_public module_start(s64 argc, const void *args) { (void)argc;(void)args; return 0; }
s32 attr_public module_stop(s64 argc, const void *args) { (void)argc;(void)args; return 0; }
