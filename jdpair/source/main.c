/*
 * jdpair - GoldHEN plugin: on-console redirect so the OFFICIAL Just Dance
 * Controller app pairs with this JDMO PS4, no PC in the loop.
 *
 *   DNS :53  -> answers prod.just-dance.com with THIS console's IP, forwards rest
 *   TLS :443 -> presents the cert the iPhone trusts, proxies /sessions/* to JDMO
 *
 * Built as a proper GoldHEN plugin (crtprx.o, plugin_load entry). The game
 * process can't bind ports <1024, so we sys_sdk_jailbreak() to root, bind :53
 * and :443, then drop privileges and serve. Status -> /data/jdpair.log (raw
 * open/write, like jdmo_npfix -- notifications don't render on this console).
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
#include "mbedtls/error.h"

#include "certs.h"

attr_public const char *g_pluginName = "jdpair";
attr_public const char *g_pluginDesc = "JD Controller pairing redirect -> JDMO";
attr_public const char *g_pluginAuth = "c0lly";
attr_public uint32_t g_pluginVersion = 0x00000101;

/* ---- config ---- */
#define REDIRECT_HOST   "prod.just-dance.com"
#define JMCS_UPSTREAM   "jmcs-main.c0llydoll.com"
#define JMCS_PORT       443
#define DNS_UPSTREAM    "1.1.1.1"
#define DNS_PORT        53
#define HTTPS_PORT      443
#define LOGPATH         "/data/jdpair.log"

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

/* ================= TLS server ================================================= */
static mbedtls_x509_crt     g_srvcrt;
static mbedtls_pk_context   g_srvkey;
static mbedtls_ctr_drbg_context g_drbg;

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
    logln("=== jdpair plugin starting ===");
    sceSysmoduleLoadModule(ORBIS_SYSMODULE_RANDOM);   /* so sceRandomGetRandomNumber works */
    detect_self_ip();
    logf("console IP = %s", g_self_ip);

    /* Escalate to root so we can bind the privileged ports, bind both, then drop. */
    struct jailbreak_backup jb; memset(&jb,0,sizeof(jb));
    int jr = sys_sdk_jailbreak(&jb);
    logf("jailbreak %s", jr==0?"OK":"returned nonzero");

    int ds = socket(AF_INET, SOCK_DGRAM, 0);
    int yes = 1; if (ds>=0) setsockopt(ds, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in da; memset(&da,0,sizeof(da)); da.sin_family=AF_INET; da.sin_addr.s_addr=INADDR_ANY; da.sin_port=htons(DNS_PORT);
    int dbind = (ds>=0) ? bind(ds,(struct sockaddr*)&da,sizeof(da)) : -1;
    logln(dbind==0 ? "bind :53 OK" : "bind :53 FAILED");

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls>=0) setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in la; memset(&la,0,sizeof(la)); la.sin_family=AF_INET; la.sin_addr.s_addr=INADDR_ANY; la.sin_port=htons(HTTPS_PORT);
    int lbind = (ls>=0) ? bind(ls,(struct sockaddr*)&la,sizeof(la)) : -1;
    logln(lbind==0 ? "bind :443 OK" : "bind :443 FAILED");

    sys_sdk_unjailbreak(&jb);
    logln("privileges dropped");

    if (dbind!=0 || lbind!=0) { logln("FATAL: could not bind ports; aborting"); return NULL; }

    mbedtls_x509_crt_init(&g_srvcrt); mbedtls_pk_init(&g_srvkey); mbedtls_ctr_drbg_init(&g_drbg);
    if (mbedtls_ctr_drbg_seed(&g_drbg, ps4_rng, NULL, (const unsigned char*)"jdpair", 6) != 0) { logln("drbg seed FAILED"); return NULL; }
    if (mbedtls_x509_crt_parse(&g_srvcrt, (const unsigned char*)SRV_CERT_PEM, sizeof(SRV_CERT_PEM)) != 0) { logln("cert parse FAILED"); return NULL; }
    if (mbedtls_pk_parse_key(&g_srvkey, (const unsigned char*)SRV_KEY_PEM, sizeof(SRV_KEY_PEM), NULL, 0, mbedtls_ctr_drbg_random, &g_drbg) != 0) { logln("key parse FAILED"); return NULL; }

    pthread_attr_t det; pthread_attr_init(&det); pthread_attr_setdetachstate(&det, PTHREAD_CREATE_DETACHED);
    pthread_t t1, t2;
    pthread_create(&t1, &det, dns_thread,  (void*)(intptr_t)ds);
    pthread_create(&t2, &det, https_thread,(void*)(intptr_t)ls);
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
