// webauthn.h - minimal software WebAuthn authenticator for JDMO (ES256 / P-256)
// Produces the exact JSON the SimpleWebAuthn server expects for
// /passkeys/v1/register/finish and /passkeys/v1/login/finish.
#ifndef JDMO_WEBAUTHN_H
#define JDMO_WEBAUTHN_H

#include <stdint.h>

// RNG hook: must fill dest with `size` cryptographically-random bytes, return 1 on success.
// (On PS4 this wraps sceRandomGetRandomNumber; in the host test it wraps the OS RNG.)
void wa_set_rng(int (*rng)(uint8_t* dest, unsigned size));

// Generate a fresh P-256 keypair + a random credentialId.
//   priv[32]  - private key (store securely on console only)
//   pub[64]   - public key (raw X||Y)
//   credId[32]- random credential id
// Returns 1 on success, 0 on failure.
int wa_keygen(uint8_t priv[32], uint8_t pub[64], uint8_t credId[32]);

// Build the RegistrationResponseJSON (the object sent as "response" to register/finish).
// challenge_b64: the base64url challenge string exactly as received from register/start.
// Returns length written (>0) or -1 on error.
int wa_registration_response(const char* challenge_b64, const char* origin, const char* rpId,
                             const uint8_t pub[64], const uint8_t* credId, int credIdLen,
                             char* out, int outsz);

// Build the AuthenticationResponseJSON (the object sent as "response" to login/finish).
// userHandle_b64 may be NULL/empty to omit the field.
// Returns length written (>0) or -1 on error.
int wa_assertion_response(const char* challenge_b64, const char* origin, const char* rpId,
                          const uint8_t priv[32], const uint8_t* credId, int credIdLen,
                          const char* userHandle_b64,
                          char* out, int outsz);

#endif
