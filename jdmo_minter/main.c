// jdmo_minter (Tier B) - standalone OpenOrbis PS4 homebrew.
// ---------------------------------------------------------------------------------------
// Fully autonomous, captcha-free JDMO auth on-console using a SOFTWARE PASSKEY (WebAuthn).
//
//   First run  : uses the Hub authToken already in /data/jdmo_authtoken.txt to register a
//                P-256 passkey (keypair generated and kept on THIS console) with the Hub.
//   Every run  : logs in via that passkey (no captcha, no browser) to get a fresh authToken,
//                then fetches a fresh ticket - all with no PC, no FTP, no token copying.
//
// Flow: [have passkey?] -> (no) bootstrap-register  -> passkey-login -> get-ticket -> save.
// Stores: /data/jdmo_pk.bin (private key, console-only), /data/jdmo_cred.bin (credential id),
//         /data/jdmo_uh.txt (user handle), /data/jdmo_authtoken.txt (refreshed each run),
//         /data/jdmo_ticket.txt (output for the game plugin).

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

#include <orbis/Http.h>
#include <orbis/Ssl.h>
#include <orbis/Net.h>
#include <orbis/Sysmodule.h>
#include <orbis/Random.h>

#include "webauthn.h"

extern int sceKernelUsleep(unsigned int microseconds);
extern int sceSystemServiceLoadExec(const char* path, char* const argv[]);
extern int32_t sceHttpSetRequestContentLength(int32_t id, uint64_t contentLength);

// ---- config ----
#define HUB            "https://hub-api.c0llydoll.com"
#define URL_REG_START  HUB "/passkeys/v1/register/start"
#define URL_REG_FIN    HUB "/passkeys/v1/register/finish"
#define URL_LOG_START  HUB "/passkeys/v1/login/start"
#define URL_LOG_FIN    HUB "/passkeys/v1/login/finish"
#define URL_TICKET     HUB "/auth/v1/get-ticket"
#define ORIGIN         "https://c0llydoll.com"
#define RPID_DEFAULT   "c0llydoll.com"

#define F_LOG   "/data/jdmo_minter.log"
#define F_TOKEN "/data/jdmo_authtoken.txt"
#define F_PK    "/data/jdmo_pk.bin"
#define F_CRED  "/data/jdmo_cred.bin"
#define F_UH    "/data/jdmo_uh.txt"
#define F_TICK  "/data/jdmo_ticket.txt"

#define NET_POOLSIZE (16 * 1024)
#ifndef ORBIS_HTTP_HEADER_OVERWRITE
#define ORBIS_HTTP_HEADER_OVERWRITE 0
#endif

// ---- notification ----
typedef struct { int type,req_id,priority,msg_id,target_id,use_icon_image_uri; char message[1024],icon_uri[1024],unk[1024]; } Notif;
extern int sceKernelSendNotificationRequest(int device, Notif* req, size_t size, int blocking);
static void notify(const char* m){ Notif r; memset(&r,0,sizeof(r)); r.use_icon_image_uri=1; r.target_id=-1;
    strncpy(r.message,m,sizeof(r.message)-1); strncpy(r.icon_uri,"cxml://psnotification/tex_icon_system",sizeof(r.icon_uri)-1);
    sceKernelSendNotificationRequest(0,&r,sizeof(r),0); }

static void logline(const char* s){ FILE* f=fopen(F_LOG,"ab"); if(f){ fwrite(s,1,strlen(s),f); fclose(f);} }
static void logkv(const char* k,int v){ char b[96]; snprintf(b,sizeof(b),"%s=%d\n",k,v); logline(b); }

// ---- RNG for the authenticator (kernel CSPRNG) ----
// sceRandomGetRandomNumber caps at 64 bytes per call; chunk to stay under it.
static int rng(uint8_t* d, unsigned n){
    unsigned off=0;
    while(off<n){ unsigned c=(n-off)>64?64:(n-off); sceRandomGetRandomNumber(d+off, c); off+=c; }
    return 1;
}

// ---- tiny file helpers ----
static int read_file(const char* p, void* buf, int max){ FILE* f=fopen(p,"rb"); if(!f) return -1; int n=(int)fread(buf,1,max,f); fclose(f); return n; }
static int write_file(const char* p, const void* buf, int n){ FILE* f=fopen(p,"wb"); if(!f) return 0; int w=(int)fwrite(buf,1,n,f); fclose(f); return w==n; }
static int exists(const char* p){ FILE* f=fopen(p,"rb"); if(f){ fclose(f); return 1;} return 0; }

// ---- JSON string extraction (flat, good enough for these responses) ----
static int json_str(const char* src, const char* key, char* out, int outsz){
    const char* p=strstr(src,key); if(!p) return 0; p+=strlen(key);
    int o=0; while(*p && *p!='"' && o<outsz-1) out[o++]=*p++; out[o]=0; return o;
}
// find anchor first, then key after it (for nested objects like "user":{...,"id":"..."} )
static int json_str_after(const char* src, const char* anchor, const char* key, char* out, int outsz){
    const char* a=strstr(src,anchor); if(!a) return 0; return json_str(a,key,out,outsz);
}

// ---- HTTP ----
static int g_net=0,g_ssl=0,g_http=0,g_tpl=-1,g_conn=-1;
static int skipSsl(int a, unsigned b, void* const c[], int d, void* e){ (void)a;(void)b;(void)c;(void)d;(void)e; return 1; }

static int http_init(void){
    // libSceRandom is a loadable (non-internal) module; it must be loaded before
    // sceRandomGetRandomNumber can be called, or the call faults.
    if(sceSysmoduleLoadModule(ORBIS_SYSMODULE_RANDOM)<0) logline("load RANDOM failed\n");
    if(sceSysmoduleLoadModuleInternal(ORBIS_SYSMODULE_INTERNAL_NET)<0){ logline("load NET failed\n"); return 0; }
    if(sceSysmoduleLoadModuleInternal(ORBIS_SYSMODULE_INTERNAL_HTTP)<0){ logline("load HTTP failed\n"); return 0; }
    if(sceSysmoduleLoadModuleInternal(ORBIS_SYSMODULE_INTERNAL_SSL)<0){ logline("load SSL failed\n"); return 0; }
    sceNetInit();
    g_net=sceNetPoolCreate("jdmo",NET_POOLSIZE,0); if(g_net<0){ logline("netpool failed\n"); return 0; }
    g_ssl=sceSslInit(SSL_POOLSIZE);                if(g_ssl<0){ logline("sslinit failed\n");  return 0; }
    g_http=sceHttpInit(g_net,g_ssl,LIBHTTP_POOLSIZE); if(g_http<0){ logline("httpinit failed\n"); return 0; }
    // One template + one keep-alive connection, reused for every request (all go to the same
    // host). A single TLS handshake avoids both the per-request SSL cost and the teardown crash.
    g_tpl=sceHttpCreateTemplate(g_http,"jdmo_minter/2.0",ORBIS_HTTP_VERSION_1_1,1);
    if(g_tpl<0){ logline("tpl fail\n"); return 0; }
    sceHttpsSetSslCallback(g_tpl,skipSsl,NULL);
    g_conn=sceHttpCreateConnectionWithURL(g_tpl,HUB "/",1);
    if(g_conn<0){ logkv("conn fail",g_conn); return 0; }
    return 1;
}

// Perform one request on the shared connection. method: "GET"/"POST". bearer/body may be NULL.
static int http_do(const char* method, const char* url, const char* bearer,
                   const char* body, int bodyLen, char* resp, int respsz, int32_t* statusOut){
    int ok=0; int32_t status=0;
    int isPost = (strcmp(method,"POST")==0);
    int m = isPost ? ORBIS_METHOD_POST : ORBIS_METHOD_GET;
    int req = sceHttpCreateRequestWithURL(g_conn, m, url, (body&&bodyLen>0)?(uint64_t)bodyLen:0);
    if(req>=0){
        if(isPost) sceHttpAddRequestHeader(req,"Content-Type","application/json",ORBIS_HTTP_HEADER_OVERWRITE);
        sceHttpAddRequestHeader(req,"Accept","application/json",ORBIS_HTTP_HEADER_OVERWRITE);
        if(bearer){ char h[1100]; snprintf(h,sizeof(h),"Bearer %s",bearer);
                    sceHttpAddRequestHeader(req,"Authorization",h,ORBIS_HTTP_HEADER_OVERWRITE); }
        // POST on this libSceHttp needs its content length set explicitly (0 for the bodyless
        // start calls) or the send path reads an uninitialized length and faults.
        if(isPost) sceHttpSetRequestContentLength(req, (uint64_t)((body&&bodyLen>0)?bodyLen:0));
        // Send with a body only when one is provided (the *start* endpoints take none).
        int sr = (body && bodyLen>0) ? sceHttpSendRequest(req, body, (size_t)bodyLen)
                                     : sceHttpSendRequest(req, NULL, 0);
        sceHttpGetStatusCode(req,&status);
        if(sr>=0){
            int total=0;
            while(total<respsz-1){ int n=sceHttpReadData(req,resp+total,respsz-1-total); if(n<=0) break; total+=n; }
            resp[total]=0; ok=1;
        }
    }
    if(statusOut) *statusOut=status;
    // NOTE: deliberately not calling sceHttpDeleteRequest/Connection/Template here.
    // Tearing those down mid-run faults on this firmware, and this tool runs once and
    // exits (sceSystemServiceLoadExec frees everything), so leaking a few handles across
    // the ~6 requests in one run is harmless.
    return ok;
}

static char g_resp[16384];

// Register a software passkey using the existing authToken. Returns 1 on success.
static int bootstrap_register(const char* bearer){
    logline("bootstrap: register passkey\n");
    int32_t st=0;
    if(!http_do("POST",URL_REG_START,bearer,NULL,0,g_resp,sizeof(g_resp),&st) || st!=200){ logkv("regstart status",st); return 0; }
    char challengeId[128]={0}, challenge[256]={0}, rpId[128]={0}, uh[256]={0};
    json_str(g_resp,"\"challengeId\":\"",challengeId,sizeof(challengeId));
    json_str(g_resp,"\"challenge\":\"",challenge,sizeof(challenge));
    if(!json_str_after(g_resp,"\"rp\":","\"id\":\"",rpId,sizeof(rpId))) strcpy(rpId,RPID_DEFAULT);
    json_str_after(g_resp,"\"user\":","\"id\":\"",uh,sizeof(uh));   // user handle (base64url)
    if(!challengeId[0]||!challenge[0]){ logline("regstart parse fail\n"); return 0; }

    uint8_t priv[32],pub[64],cred[32];
    if(!wa_keygen(priv,pub,cred)){ logline("keygen fail\n"); return 0; }

    static char respjson[4096];
    int rl=wa_registration_response(challenge,ORIGIN,rpId,pub,cred,32,respjson,sizeof(respjson));
    if(rl<=0){ logline("reg build fail\n"); return 0; }

    static char body[6144];
    int bl=snprintf(body,sizeof(body),
        "{\"challengeId\":\"%s\",\"response\":%s,\"name\":\"PS4 (JDMO Minter)\"}",challengeId,respjson);

    if(!http_do("POST",URL_REG_FIN,bearer,body,bl,g_resp,sizeof(g_resp),&st) || st!=200){
        logkv("regfinish status",st); logline(g_resp); logline("\n"); return 0; }

    if(!write_file(F_PK,priv,32) || !write_file(F_CRED,cred,32)){ logline("store key fail\n"); return 0; }
    if(uh[0]) write_file(F_UH,uh,(int)strlen(uh));
    logline("passkey registered + stored\n");
    return 1;
}

// Passkey login -> returns fresh token in tokenOut. Returns 1 on success.
static int passkey_login(char* tokenOut, int tokenSz){
    int32_t st=0;
    if(!http_do("POST",URL_LOG_START,NULL,NULL,0,g_resp,sizeof(g_resp),&st) || st!=200){ logkv("logstart status",st); return 0; }
    char challengeId[128], challenge[256], rpId[128];
    json_str(g_resp,"\"challengeId\":\"",challengeId,sizeof(challengeId));
    json_str(g_resp,"\"challenge\":\"",challenge,sizeof(challenge));
    if(!json_str(g_resp,"\"rpId\":\"",rpId,sizeof(rpId))) strcpy(rpId,RPID_DEFAULT);
    if(!challengeId[0]||!challenge[0]){ logline("logstart parse fail\n"); return 0; }

    uint8_t priv[32],cred[32]; char uh[256]={0};
    if(read_file(F_PK,priv,32)!=32 || read_file(F_CRED,cred,32)!=32){ logline("no stored key\n"); return 0; }
    int un=read_file(F_UH,uh,sizeof(uh)-1); if(un>0) uh[un]=0; else uh[0]=0;

    static char respjson[4096];
    int rl=wa_assertion_response(challenge,ORIGIN,rpId,priv,cred,32,uh[0]?uh:NULL,respjson,sizeof(respjson));
    if(rl<=0){ logline("assert build fail\n"); return 0; }

    static char body[6144];
    int bl=snprintf(body,sizeof(body),
        "{\"challengeId\":\"%s\",\"response\":%s,\"isTauri\":false}",challengeId,respjson);

    if(!http_do("POST",URL_LOG_FIN,NULL,body,bl,g_resp,sizeof(g_resp),&st) || st!=200){
        logkv("logfinish status",st); logline(g_resp); logline("\n"); return 0; }

    if(!json_str(g_resp,"\"token\":\"",tokenOut,tokenSz)){ logline("no token in login resp\n"); return 0; }
    logline("passkey login ok\n");
    return 1;
}

// get-ticket with bearer -> save ticket file. Returns 1 on success.
static int mint_ticket(const char* bearer){
    int32_t st=0;
    if(!http_do("GET",URL_TICKET,bearer,NULL,0,g_resp,sizeof(g_resp),&st) || st!=200){ logkv("ticket status",st); return 0; }
    char* t=strstr(g_resp,"\"ticket\":\""); if(!t){ logline("no ticket field\n"); return 0; }
    t+=10; char ticket[4096]; int k=0; while(t[k]&&t[k]!='"'&&k<(int)sizeof(ticket)-1){ ticket[k]=t[k]; k++; } ticket[k]=0;
    if(!write_file(F_TICK,ticket,k)){ logline("ticket write fail\n"); return 0; }
    logline("ticket saved\n");
    return 1;
}

int main(void){
    logline("=== JDMO Minter start ===\n");
    wa_set_rng(rng);
    if(!http_init()){ notify("JDMO: network init failed (see log)"); goto done; }

    // 1) ensure we have a passkey; bootstrap from the existing token if not
    if(!(exists(F_PK) && exists(F_CRED))){
        char tok[1200]; int n=read_file(F_TOKEN,tok,sizeof(tok)-1);
        if(n<=0){ notify("JDMO first-time setup: put your Hub token in /data/jdmo_authtoken.txt, then run again"); goto done; }
        tok[n]=0; while(n>0){ char c=tok[n-1]; if(c=='\n'||c=='\r'||c==' '||c=='\t') tok[--n]=0; else break; }
        if(!bootstrap_register(tok)){ notify("JDMO: passkey setup failed (see /data/jdmo_minter.log)"); goto done; }
        notify("JDMO: passkey registered on this PS4 - future logins are automatic");
    }

    // 2) passkey login -> fresh token (captcha-free, no browser)
    char token[1200];
    if(!passkey_login(token,sizeof(token))){ notify("JDMO: passkey login failed (see log)"); goto done; }
    write_file(F_TOKEN,token,(int)strlen(token));   // refresh stored token

    // 3) mint a fresh ticket for the game plugin
    if(mint_ticket(token)) notify("JDMO: fresh ticket saved - launch Just Dance now!");
    else                   notify("JDMO: login ok but ticket mint failed (see log)");

done:
    logline("=== jdmo_minter done ===\n");
    sceKernelUsleep(400000);
    sceSystemServiceLoadExec("exit", NULL);
    return 0;
}
