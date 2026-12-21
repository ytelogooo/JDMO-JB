// webauthn.c - software WebAuthn authenticator (ES256/P-256) for JDMO.
// Builds clientDataJSON, authenticatorData, attestationObject (fmt "none"),
// a COSE EC2 public key, and DER-encoded ECDSA signatures, then assembles the
// RegistrationResponseJSON / AuthenticationResponseJSON that SimpleWebAuthn verifies.

#include "webauthn.h"
#include "uecc/uECC.h"
#include <string.h>
#include <stdio.h>

// ----- RNG plumbing (uECC needs one even for deterministic signing: side-channel blinding) -----
static int (*g_rng)(uint8_t *, unsigned) = 0;
static int uecc_rng_adapter(uint8_t *dest, unsigned size) {
    return g_rng ? g_rng(dest, size) : 0;
}
void wa_set_rng(int (*rng)(uint8_t *dest, unsigned size)) {
    g_rng = rng;
    uECC_set_rng(uecc_rng_adapter);
}

// ----- SHA-256 via uECC's built-in context -----
static void wa_sha256(const uint8_t *d, unsigned n, uint8_t out[32]) {
    uECC_SHA256_HashContext ctx;
    uECC_SHA256_HashContext_init(&ctx);
    ctx.uECC.init_hash(&ctx.uECC);
    ctx.uECC.update_hash(&ctx.uECC, d, n);
    ctx.uECC.finish_hash(&ctx.uECC, out);
}

// ----- base64url (no padding) -----
static const char B64U[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static int b64url(const uint8_t *in, int n, char *out) {
    int i = 0, o = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = B64U[(v >> 18) & 63];
        out[o++] = B64U[(v >> 12) & 63];
        out[o++] = B64U[(v >> 6) & 63];
        out[o++] = B64U[v & 63];
        i += 3;
    }
    int r = n - i;
    if (r == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64U[(v >> 18) & 63];
        out[o++] = B64U[(v >> 12) & 63];
    } else if (r == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64U[(v >> 18) & 63];
        out[o++] = B64U[(v >> 12) & 63];
        out[o++] = B64U[(v >> 6) & 63];
    }
    out[o] = 0;
    return o;
}

// ----- DER-encode an ECDSA signature given raw r||s (32+32) -----
static int der_int(const uint8_t *v, uint8_t *out) {
    int i = 0;
    while (i < 31 && v[i] == 0)
        i++; // strip leading zero bytes
    int len = 32 - i;
    const uint8_t *p = v + i;
    int pad = (p[0] & 0x80) ? 1 : 0; // prepend 0x00 if high bit set (keep positive)
    int o = 0;
    out[o++] = 0x02;
    out[o++] = (uint8_t)(len + pad);
    if (pad)
        out[o++] = 0x00;
    memcpy(out + o, p, len);
    o += len;
    return o;
}
static int der_sig(const uint8_t sig[64], uint8_t *out) {
    uint8_t rb[40], sb[40];
    int rl = der_int(sig, rb), sl = der_int(sig + 32, sb);
    int o = 0;
    out[o++] = 0x30;
    out[o++] = (uint8_t)(rl + sl); // body always < 128 for P-256
    memcpy(out + o, rb, rl);
    o += rl;
    memcpy(out + o, sb, sl);
    o += sl;
    return o;
}

// ----- COSE_Key for an EC2 ES256 public key (raw pub = X||Y) -----
static int cose_key(const uint8_t pub[64], uint8_t *out) {
    int o = 0;
    out[o++] = 0xA5; // map(5)
    out[o++] = 0x01;
    out[o++] = 0x02; // 1 (kty) : 2 (EC2)
    out[o++] = 0x03;
    out[o++] = 0x26; // 3 (alg) : -7 (ES256)
    out[o++] = 0x20;
    out[o++] = 0x01; // -1 (crv): 1 (P-256)
    out[o++] = 0x21;
    out[o++] = 0x58;
    out[o++] = 0x20;
    memcpy(out + o, pub, 32);
    o += 32; // -2 (x): bytes(32)
    out[o++] = 0x22;
    out[o++] = 0x58;
    out[o++] = 0x20;
    memcpy(out + o, pub + 32, 32);
    o += 32;  // -3 (y): bytes(32)
    return o; // 77
}

// ----- authenticatorData -----
// assertion:   rpIdHash(32) | flags(1) | signCount(4)
// attestation: ... | AAGUID(16) | credIdLen(2) | credId | COSE key
static int auth_data(const char *rpId, int registration, const uint8_t *credId, int credIdLen,
                     const uint8_t pub[64], uint8_t *out) {
    uint8_t h[32];
    wa_sha256((const uint8_t *)rpId, (unsigned)strlen(rpId), h);
    memcpy(out, h, 32);
    int o = 32;
    out[o++] = registration ? 0x45 : 0x05; // UP|UV (+AT for registration)
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0; // signCount 0 (SimpleWebAuthn treats 0 as "no counter")
    if (registration) {
        memset(out + o, 0, 16);
        o += 16; // AAGUID (all zero)
        out[o++] = (uint8_t)((credIdLen >> 8) & 0xff);
        out[o++] = (uint8_t)(credIdLen & 0xff);
        memcpy(out + o, credId, credIdLen);
        o += credIdLen;
        o += cose_key(pub, out + o);
    }
    return o;
}

// ----- attestationObject: CBOR { fmt:"none", attStmt:{}, authData:<bytes> } -----
static int attestation_object(const uint8_t *ad, int adLen, uint8_t *out) {
    int o = 0;
    out[o++] = 0xA3;
    out[o++] = 0x63;
    out[o++] = 'f';
    out[o++] = 'm';
    out[o++] = 't';
    out[o++] = 0x64;
    out[o++] = 'n';
    out[o++] = 'o';
    out[o++] = 'n';
    out[o++] = 'e';
    out[o++] = 0x67;
    memcpy(out + o, "attStmt", 7);
    o += 7;
    out[o++] = 0xA0;
    out[o++] = 0x68;
    memcpy(out + o, "authData", 8);
    o += 8;
    if (adLen < 24) {
        out[o++] = (uint8_t)(0x40 | adLen);
    } else if (adLen < 256) {
        out[o++] = 0x58;
        out[o++] = (uint8_t)adLen;
    } else {
        out[o++] = 0x59;
        out[o++] = (uint8_t)((adLen >> 8) & 0xff);
        out[o++] = (uint8_t)(adLen & 0xff);
    }
    memcpy(out + o, ad, adLen);
    o += adLen;
    return o;
}

static int client_data(const char *type, const char *challenge_b64, const char *origin, char *out, int cap) {
    int n =
        snprintf(out, cap, "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":false}",
                 type, challenge_b64, origin);
    return (n > 0 && n < cap) ? n : -1;
}

int wa_keygen(uint8_t priv[32], uint8_t pub[64], uint8_t credId[32]) {
    if (!uECC_make_key(pub, priv, uECC_secp256r1()))
        return 0;
    if (!g_rng || !g_rng(credId, 32))
        return 0;
    return 1;
}

int wa_registration_response(const char *challenge_b64, const char *origin, const char *rpId,
                             const uint8_t pub[64], const uint8_t *credId, int credIdLen, char *out,
                             int outsz) {
    char cdj[512];
    int cdjLen = client_data("webauthn.create", challenge_b64, origin, cdj, sizeof(cdj));
    if (cdjLen < 0)
        return -1;
    uint8_t ad[256];
    int adLen = auth_data(rpId, 1, credId, credIdLen, pub, ad);
    uint8_t att[384];
    int attLen = attestation_object(ad, adLen, att);
    char cdjB[720];
    b64url((const uint8_t *)cdj, cdjLen, cdjB);
    char attB[560];
    b64url(att, attLen, attB);
    char cidB[64];
    b64url(credId, credIdLen, cidB);
    return snprintf(out, outsz,
                    "{\"id\":\"%s\",\"rawId\":\"%s\",\"type\":\"public-key\","
                    "\"authenticatorAttachment\":\"platform\",\"clientExtensionResults\":{},"
                    "\"response\":{\"clientDataJSON\":\"%s\",\"attestationObject\":\"%s\",\"transports\":["
                    "\"internal\"]}}",
                    cidB, cidB, cdjB, attB);
}

int wa_assertion_response(const char *challenge_b64, const char *origin, const char *rpId,
                          const uint8_t priv[32], const uint8_t *credId, int credIdLen,
                          const char *userHandle_b64, char *out, int outsz) {
    char cdj[512];
    int cdjLen = client_data("webauthn.get", challenge_b64, origin, cdj, sizeof(cdj));
    if (cdjLen < 0)
        return -1;
    uint8_t ad[64];
    int adLen = auth_data(rpId, 0, 0, 0, 0, ad); // 37 bytes
    uint8_t cdjHash[32];
    wa_sha256((const uint8_t *)cdj, cdjLen, cdjHash);
    // signature is over authenticatorData || SHA256(clientDataJSON)
    uint8_t signbuf[64 + 32];
    memcpy(signbuf, ad, adLen);
    memcpy(signbuf + adLen, cdjHash, 32);
    uint8_t msgHash[32];
    wa_sha256(signbuf, adLen + 32, msgHash);
    uint8_t raw[64];
    uECC_SHA256_HashContext hctx;
    uECC_SHA256_HashContext_init(&hctx);
    if (!uECC_sign_deterministic(priv, msgHash, 32, &hctx.uECC, raw, uECC_secp256r1()))
        return -1;
    uint8_t der[80];
    int derLen = der_sig(raw, der);
    char cdjB[720];
    b64url((const uint8_t *)cdj, cdjLen, cdjB);
    char adB[64];
    b64url(ad, adLen, adB);
    char sigB[128];
    b64url(der, derLen, sigB);
    char cidB[64];
    b64url(credId, credIdLen, cidB);
    char uh[256];
    if (userHandle_b64 && userHandle_b64[0])
        snprintf(uh, sizeof(uh), ",\"userHandle\":\"%s\"", userHandle_b64);
    else
        uh[0] = 0;
    return snprintf(
        out, outsz,
        "{\"id\":\"%s\",\"rawId\":\"%s\",\"type\":\"public-key\","
        "\"authenticatorAttachment\":\"platform\",\"clientExtensionResults\":{},"
        "\"response\":{\"clientDataJSON\":\"%s\",\"authenticatorData\":\"%s\",\"signature\":\"%s\"%s}}",
        cidB, cidB, cdjB, adB, sigB, uh);
}
