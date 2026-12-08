#ifndef PEER_ID_MLDSA_H
#define PEER_ID_MLDSA_H

/**
 * @file peer_id_mldsa.h
 * @brief ML-DSA (FIPS 204) identity keys.
 *
 * Public keys are a DER SubjectPublicKeyInfo carried under the PKIX key type
 * and private keys a DER OneAsymmetricKey holding the 32 byte seed, carried
 * under the PKCS8 key type, both as RFC 9881 defines them. No other algorithm
 * is accepted in those containers.
 *
 * A peer ID is the hash of the encoded public key, so one key must have
 * exactly one encoding. Both encodings have a fixed layout for each parameter
 * set, and input is accepted only if it matches that layout byte for byte.
 *
 * Key generation, signing and verification are done by mldsa-native.
 *
 * Experimental: the libp2p specification for these key types is not final.
 */

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

#include "peer_id/peer_id.h"

/** Length of an ML-DSA private seed, in bytes. */
#define PEER_ID_MLDSA_SEED_LEN ((size_t)32U)
/** Length of the seed-only OneAsymmetricKey of any parameter set, in bytes. */
#define PEER_ID_MLDSA_PKCS8_LEN ((size_t)54U)

typedef enum peer_id_mldsa_variant
{
	PEER_ID_MLDSA_44 = 44,
	PEER_ID_MLDSA_65 = 65,
	PEER_ID_MLDSA_87 = 87
} peer_id_mldsa_variant_t;

/** Encode the private key that `seed` yields as a seed-only OneAsymmetricKey. */
peer_id_error_t peer_id_mldsa_pkcs8_from_seed(peer_id_mldsa_variant_t variant,
					      const uint8_t seed[PEER_ID_MLDSA_SEED_LEN],
					      uint8_t out_pkcs8[PEER_ID_MLDSA_PKCS8_LEN]);

/** Generate a new private key as a seed-only OneAsymmetricKey. */
peer_id_error_t peer_id_mldsa_generate_pkcs8(peer_id_mldsa_variant_t variant, uint8_t out_pkcs8[PEER_ID_MLDSA_PKCS8_LEN]);

/** Check that `pkcs8` is the seed-only OneAsymmetricKey of an ML-DSA key. */
peer_id_error_t peer_id_mldsa_pkcs8_check(const uint8_t *pkcs8, size_t pkcs8_len, peer_id_mldsa_variant_t *out_variant);

/** Check that `spki` is the SubjectPublicKeyInfo of an ML-DSA key. */
peer_id_error_t peer_id_mldsa_spki_check(const uint8_t *spki, size_t spki_len, peer_id_mldsa_variant_t *out_variant);

/** Derive the SubjectPublicKeyInfo of a private key. The caller frees `*out_spki`. */
peer_id_error_t peer_id_mldsa_spki_from_pkcs8(const uint8_t *pkcs8, size_t pkcs8_len, uint8_t **out_spki,
					      size_t *out_spki_len);

/** Length of a signature of `variant` in bytes, or 0 if the variant is unknown. */
size_t peer_id_mldsa_signature_len(peer_id_mldsa_variant_t variant);

/**
 * Sign the message itself (pure ML-DSA, randomized) with an empty context
 * string. The caller frees `*out_sig`.
 */
peer_id_error_t peer_id_mldsa_sign(const uint8_t *pkcs8, size_t pkcs8_len, const uint8_t *msg, size_t msg_len,
				   uint8_t **out_sig, size_t *out_sig_len);

/**
 * Return 1 if `sig` is a valid signature of `msg` under the key in `spki`,
 * with an empty context string, and 0 otherwise.
 */
int peer_id_mldsa_verify(const uint8_t *spki, size_t spki_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
			 size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* PEER_ID_MLDSA_H */
