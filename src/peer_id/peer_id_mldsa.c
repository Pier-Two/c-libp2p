#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#elif defined(_WIN32)
#include <windows.h>
#include <wincrypt.h>
#endif

#include "mldsa/mldsa_native_all.h"
#include "peer_id/peer_id_mldsa.h"
#include "peer_id_internal.h"

/* 30 LL .. 30 0b 06 09 <oid> .. : both encodings start with 22 fixed bytes. */
#define MLDSA_PREFIX_LEN ((size_t)22U)
#define MLDSA_MAX_PUBLIC_KEY_LEN ((size_t)MLDSA87_PUBLICKEYBYTES)
#define MLDSA_MAX_SECRET_KEY_LEN ((size_t)MLDSA87_SECRETKEYBYTES)

typedef struct mldsa_params
{
	peer_id_mldsa_variant_t variant;
	uint8_t oid_last; /* id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.{17,18,19} */
	size_t public_key_len;
	size_t secret_key_len;
	size_t signature_len;
} mldsa_params_t;

static const mldsa_params_t MLDSA_PARAMS[] = {
	{PEER_ID_MLDSA_44, 0x11U, MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES},
	{PEER_ID_MLDSA_65, 0x12U, MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES},
	{PEER_ID_MLDSA_87, 0x13U, MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES},
};

#define MLDSA_PARAMS_COUNT (sizeof(MLDSA_PARAMS) / sizeof(MLDSA_PARAMS[0]))

static void secure_zero(void *ptr, size_t len)
{
#ifdef _WIN32
	SecureZeroMemory((PVOID)ptr, (SIZE_T)len);
#else
	volatile unsigned char *p;

	p = (volatile unsigned char *)ptr;
	while (len > (size_t)0U)
	{
		*p = (unsigned char)0U;
		++p;
		--len;
	}
#endif
}

int peer_id_mldsa_internal_randombytes(uint8_t *out, size_t len)
{
#if defined(__linux__)
	size_t total;

	total = (size_t)0U;
	while (total < len)
	{
		ssize_t n;

		n = getrandom(out + total, len - total, 0);
		if (n <= 0)
		{
			return -1;
		}
		total += (size_t)n;
	}
	return 0;
#elif defined(_WIN32)
	HCRYPTPROV h_prov;

	h_prov = (HCRYPTPROV)0;
	if (CryptAcquireContextA(&h_prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) == FALSE)
	{
		return -1;
	}
	if (CryptGenRandom(h_prov, (DWORD)len, (BYTE *)out) == FALSE)
	{
		CryptReleaseContext(h_prov, 0);
		return -1;
	}
	CryptReleaseContext(h_prov, 0);
	return 0;
#else
	arc4random_buf(out, len);
	return 0;
#endif
}

static const mldsa_params_t *params_for_variant(peer_id_mldsa_variant_t variant)
{
	size_t i;

	for (i = (size_t)0U; i < MLDSA_PARAMS_COUNT; ++i)
	{
		if (MLDSA_PARAMS[i].variant == variant)
		{
			return &MLDSA_PARAMS[i];
		}
	}
	return NULL;
}

/* SEQUENCE { SEQUENCE { OID }, BIT STRING { 00 <public key> } } */
static void write_spki_prefix(const mldsa_params_t *params, uint8_t out[MLDSA_PREFIX_LEN])
{
	static const uint8_t oid_head[] = {0x30U, 0x0bU, 0x06U, 0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U};
	size_t bit_string_len;
	size_t outer_len;

	bit_string_len = params->public_key_len + (size_t)1U;
	outer_len = sizeof(oid_head) + (size_t)1U + (size_t)4U + bit_string_len;

	out[0] = 0x30U;
	out[1] = 0x82U;
	out[2] = (uint8_t)(outer_len >> 8U);
	out[3] = (uint8_t)(outer_len & 0xffU);
	(void)memcpy(out + 4U, oid_head, sizeof(oid_head));
	out[16] = params->oid_last;
	out[17] = 0x03U;
	out[18] = 0x82U;
	out[19] = (uint8_t)(bit_string_len >> 8U);
	out[20] = (uint8_t)(bit_string_len & 0xffU);
	out[21] = 0x00U;
}

/* SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { [0] <seed> } } */
static void write_pkcs8_prefix(const mldsa_params_t *params, uint8_t out[MLDSA_PREFIX_LEN])
{
	static const uint8_t head[] = {0x30U, 0x34U, 0x02U, 0x01U, 0x00U, 0x30U, 0x0bU, 0x06U,
				       0x09U, 0x60U, 0x86U, 0x48U, 0x01U, 0x65U, 0x03U, 0x04U, 0x03U};

	(void)memcpy(out, head, sizeof(head));
	out[17] = params->oid_last;
	out[18] = 0x04U;
	out[19] = 0x22U;
	out[20] = 0x80U;
	out[21] = 0x20U;
}

static const mldsa_params_t *match_spki(const uint8_t *spki, size_t spki_len)
{
	size_t i;

	for (i = (size_t)0U; i < MLDSA_PARAMS_COUNT; ++i)
	{
		uint8_t prefix[MLDSA_PREFIX_LEN];

		if (spki_len != (MLDSA_PREFIX_LEN + MLDSA_PARAMS[i].public_key_len))
		{
			continue;
		}
		write_spki_prefix(&MLDSA_PARAMS[i], prefix);
		if (memcmp(spki, prefix, sizeof(prefix)) == 0)
		{
			return &MLDSA_PARAMS[i];
		}
	}
	return NULL;
}

static const mldsa_params_t *match_pkcs8(const uint8_t *pkcs8, size_t pkcs8_len)
{
	size_t i;

	if (pkcs8_len != PEER_ID_MLDSA_PKCS8_LEN)
	{
		return NULL;
	}
	for (i = (size_t)0U; i < MLDSA_PARAMS_COUNT; ++i)
	{
		uint8_t prefix[MLDSA_PREFIX_LEN];

		write_pkcs8_prefix(&MLDSA_PARAMS[i], prefix);
		/* the prefix is public: only the seed after it is secret */
		if (memcmp(pkcs8, prefix, sizeof(prefix)) == 0)
		{
			return &MLDSA_PARAMS[i];
		}
	}
	return NULL;
}

static int keypair_from_seed(const mldsa_params_t *params, uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
	switch (params->variant)
	{
	case PEER_ID_MLDSA_44:
		return libp2p_mldsa44_keypair_internal(pk, sk, seed);
	case PEER_ID_MLDSA_65:
		return libp2p_mldsa65_keypair_internal(pk, sk, seed);
	case PEER_ID_MLDSA_87:
		return libp2p_mldsa87_keypair_internal(pk, sk, seed);
	default:
		return -1;
	}
}

/*
 * Expand the key pair of a seed-only OneAsymmetricKey. Either output may be
 * NULL. The caller frees both, and wipes the secret key first.
 */
static peer_id_error_t expand_pkcs8(const uint8_t *pkcs8, size_t pkcs8_len, const mldsa_params_t **out_params,
				    uint8_t **out_pk, uint8_t **out_sk)
{
	const mldsa_params_t *params;
	uint8_t *pk;
	uint8_t *sk;

	params = match_pkcs8(pkcs8, pkcs8_len);
	if (params == NULL)
	{
		return PEER_ID_ERR_INVALID_INPUT;
	}

	pk = (uint8_t *)malloc(params->public_key_len);
	sk = (uint8_t *)malloc(params->secret_key_len);
	if ((pk == NULL) || (sk == NULL))
	{
		free(pk);
		free(sk);
		return PEER_ID_ERR_ALLOC;
	}

	if (keypair_from_seed(params, pk, sk, pkcs8 + MLDSA_PREFIX_LEN) != 0)
	{
		secure_zero(sk, params->secret_key_len);
		free(pk);
		free(sk);
		return PEER_ID_ERR_CRYPTO;
	}

	*out_params = params;
	if (out_pk != NULL)
	{
		*out_pk = pk;
	}
	else
	{
		free(pk);
	}
	if (out_sk != NULL)
	{
		*out_sk = sk;
	}
	else
	{
		secure_zero(sk, params->secret_key_len);
		free(sk);
	}
	return PEER_ID_OK;
}

peer_id_error_t peer_id_mldsa_pkcs8_from_seed(peer_id_mldsa_variant_t variant,
					      const uint8_t seed[PEER_ID_MLDSA_SEED_LEN],
					      uint8_t out_pkcs8[PEER_ID_MLDSA_PKCS8_LEN])
{
	const mldsa_params_t *params;

	if ((seed == NULL) || (out_pkcs8 == NULL))
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	params = params_for_variant(variant);
	if (params == NULL)
	{
		return PEER_ID_ERR_UNSUPPORTED_KEY;
	}
	write_pkcs8_prefix(params, out_pkcs8);
	(void)memcpy(out_pkcs8 + MLDSA_PREFIX_LEN, seed, PEER_ID_MLDSA_SEED_LEN);
	return PEER_ID_OK;
}

peer_id_error_t peer_id_mldsa_generate_pkcs8(peer_id_mldsa_variant_t variant, uint8_t out_pkcs8[PEER_ID_MLDSA_PKCS8_LEN])
{
	uint8_t seed[PEER_ID_MLDSA_SEED_LEN];
	peer_id_error_t status;

	if (out_pkcs8 == NULL)
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	if (params_for_variant(variant) == NULL)
	{
		return PEER_ID_ERR_UNSUPPORTED_KEY;
	}
	if (peer_id_mldsa_internal_randombytes(seed, sizeof(seed)) != 0)
	{
		secure_zero(seed, sizeof(seed));
		return PEER_ID_ERR_CRYPTO;
	}
	status = peer_id_mldsa_pkcs8_from_seed(variant, seed, out_pkcs8);
	secure_zero(seed, sizeof(seed));
	return status;
}

peer_id_error_t peer_id_mldsa_pkcs8_check(const uint8_t *pkcs8, size_t pkcs8_len, peer_id_mldsa_variant_t *out_variant)
{
	const mldsa_params_t *params;

	if (pkcs8 == NULL)
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	params = match_pkcs8(pkcs8, pkcs8_len);
	if (params == NULL)
	{
		return PEER_ID_ERR_INVALID_INPUT;
	}
	if (out_variant != NULL)
	{
		*out_variant = params->variant;
	}
	return PEER_ID_OK;
}

peer_id_error_t peer_id_mldsa_spki_check(const uint8_t *spki, size_t spki_len, peer_id_mldsa_variant_t *out_variant)
{
	const mldsa_params_t *params;

	if (spki == NULL)
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	params = match_spki(spki, spki_len);
	if (params == NULL)
	{
		return PEER_ID_ERR_INVALID_INPUT;
	}
	if (out_variant != NULL)
	{
		*out_variant = params->variant;
	}
	return PEER_ID_OK;
}

peer_id_error_t peer_id_mldsa_spki_from_pkcs8(const uint8_t *pkcs8, size_t pkcs8_len, uint8_t **out_spki,
					      size_t *out_spki_len)
{
	const mldsa_params_t *params;
	uint8_t *pk;
	uint8_t *spki;
	peer_id_error_t status;

	params = NULL;
	pk = NULL;

	if ((pkcs8 == NULL) || (out_spki == NULL) || (out_spki_len == NULL))
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	*out_spki = NULL;
	*out_spki_len = (size_t)0U;

	status = expand_pkcs8(pkcs8, pkcs8_len, &params, &pk, NULL);
	if (status != PEER_ID_OK)
	{
		return status;
	}

	spki = (uint8_t *)malloc(MLDSA_PREFIX_LEN + params->public_key_len);
	if (spki == NULL)
	{
		free(pk);
		return PEER_ID_ERR_ALLOC;
	}
	write_spki_prefix(params, spki);
	(void)memcpy(spki + MLDSA_PREFIX_LEN, pk, params->public_key_len);
	free(pk);

	*out_spki = spki;
	*out_spki_len = MLDSA_PREFIX_LEN + params->public_key_len;
	return PEER_ID_OK;
}

size_t peer_id_mldsa_signature_len(peer_id_mldsa_variant_t variant)
{
	const mldsa_params_t *params;

	params = params_for_variant(variant);
	return (params == NULL) ? (size_t)0U : params->signature_len;
}

peer_id_error_t peer_id_mldsa_sign(const uint8_t *pkcs8, size_t pkcs8_len, const uint8_t *msg, size_t msg_len,
				   uint8_t **out_sig, size_t *out_sig_len)
{
	static const uint8_t empty[1] = {0U};
	const mldsa_params_t *params;
	uint8_t *sk;
	uint8_t *sig;
	peer_id_error_t status;
	int rc;

	params = NULL;
	sk = NULL;

	if ((pkcs8 == NULL) || (out_sig == NULL) || (out_sig_len == NULL) || ((msg == NULL) && (msg_len != (size_t)0U)))
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	*out_sig = NULL;
	*out_sig_len = (size_t)0U;
	if (msg == NULL)
	{
		msg = empty;
	}

	status = expand_pkcs8(pkcs8, pkcs8_len, &params, NULL, &sk);
	if (status != PEER_ID_OK)
	{
		return status;
	}

	sig = (uint8_t *)malloc(params->signature_len);
	if (sig == NULL)
	{
		secure_zero(sk, params->secret_key_len);
		free(sk);
		return PEER_ID_ERR_ALLOC;
	}

	switch (params->variant)
	{
	case PEER_ID_MLDSA_44:
		rc = libp2p_mldsa44_signature(sig, msg, msg_len, empty, (size_t)0U, sk);
		break;
	case PEER_ID_MLDSA_65:
		rc = libp2p_mldsa65_signature(sig, msg, msg_len, empty, (size_t)0U, sk);
		break;
	case PEER_ID_MLDSA_87:
		rc = libp2p_mldsa87_signature(sig, msg, msg_len, empty, (size_t)0U, sk);
		break;
	default:
		rc = -1;
		break;
	}
	secure_zero(sk, params->secret_key_len);
	free(sk);

	if (rc != 0)
	{
		free(sig);
		return PEER_ID_ERR_CRYPTO;
	}
	*out_sig = sig;
	*out_sig_len = params->signature_len;
	return PEER_ID_OK;
}

int peer_id_mldsa_verify(const uint8_t *spki, size_t spki_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig,
			 size_t sig_len)
{
	static const uint8_t empty[1] = {0U};
	const mldsa_params_t *params;
	const uint8_t *pk;
	int rc;

	if ((spki == NULL) || (sig == NULL) || ((msg == NULL) && (msg_len != (size_t)0U)))
	{
		return 0;
	}
	if (msg == NULL)
	{
		msg = empty;
	}
	params = match_spki(spki, spki_len);
	/* a signature of any other length cannot be valid */
	if ((params == NULL) || (sig_len != params->signature_len))
	{
		return 0;
	}
	pk = spki + MLDSA_PREFIX_LEN;

	switch (params->variant)
	{
	case PEER_ID_MLDSA_44:
		rc = libp2p_mldsa44_verify(sig, msg, msg_len, empty, (size_t)0U, pk);
		break;
	case PEER_ID_MLDSA_65:
		rc = libp2p_mldsa65_verify(sig, msg, msg_len, empty, (size_t)0U, pk);
		break;
	case PEER_ID_MLDSA_87:
		rc = libp2p_mldsa87_verify(sig, msg, msg_len, empty, (size_t)0U, pk);
		break;
	default:
		rc = -1;
		break;
	}
	return (rc == 0) ? 1 : 0;
}

peer_id_error_t peer_id_internal_pub_from_private_mldsa(const uint8_t *key_data, size_t key_data_len,
							uint8_t **pubkey_buf, size_t *pubkey_len)
{
	uint8_t *spki;
	size_t spki_len;
	peer_id_error_t status;

	spki = NULL;
	spki_len = (size_t)0U;

	if ((key_data == NULL) || (pubkey_buf == NULL) || (pubkey_len == NULL))
	{
		return PEER_ID_ERR_NULL_PTR;
	}
	*pubkey_buf = NULL;
	*pubkey_len = (size_t)0U;

	status = peer_id_mldsa_spki_from_pkcs8(key_data, key_data_len, &spki, &spki_len);
	if (status != PEER_ID_OK)
	{
		return (status == PEER_ID_ERR_INVALID_INPUT) ? PEER_ID_ERR_INVALID_PROTOBUF : status;
	}
	/* The two halves of an ML-DSA key pair travel in different containers. */
	status = peer_id_internal_build_public_key_pb(PEER_ID_KEY_PKIX, spki, spki_len, pubkey_buf, pubkey_len);
	free(spki);
	return status;
}
