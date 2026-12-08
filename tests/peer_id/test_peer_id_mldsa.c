#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mldsa_vectors.h"
#include "peer_id/peer_id.h"
#include "peer_id/peer_id_mldsa.h"

#define KEY_TYPE_PKIX ((uint8_t)0x40U)
#define KEY_TYPE_PKCS8 ((uint8_t)0x41U)

static int g_failures = 0;

static void test_ok(const char *name, int cond)
{
	if (cond != 0)
	{
		printf("TEST: %-64s | PASS\n", name);
	}
	else
	{
		printf("TEST: %-64s | FAIL\n", name);
		++g_failures;
	}
}

static uint8_t *hex_to_bytes(const char *hex, size_t *out_len)
{
	size_t len = strlen(hex) / 2U;
	uint8_t *bytes = (uint8_t *)malloc(len == 0U ? 1U : len);
	size_t i;

	if (bytes == NULL)
	{
		abort();
	}
	for (i = 0U; i < len; ++i)
	{
		char pair[3] = {hex[i * 2U], hex[i * 2U + 1U], '\0'};

		bytes[i] = (uint8_t)strtoul(pair, NULL, 16);
	}
	*out_len = len;
	return bytes;
}

/* Serialize a PublicKey or PrivateKey protobuf: 08 <type> 12 <len> <data>. */
static uint8_t *key_pb(uint8_t type, const uint8_t *data, size_t data_len, size_t *out_len)
{
	uint8_t *pb = (uint8_t *)malloc(data_len + 8U);
	size_t offset = 0U;
	size_t remaining = data_len;

	if (pb == NULL)
	{
		abort();
	}
	pb[offset++] = 0x08U;
	pb[offset++] = type;
	pb[offset++] = 0x12U;
	while (remaining >= 0x80U)
	{
		pb[offset++] = (uint8_t)((remaining & 0x7fU) | 0x80U);
		remaining >>= 7U;
	}
	pb[offset++] = (uint8_t)remaining;
	if (data_len > 0U)
	{
		memcpy(pb + offset, data, data_len);
	}
	*out_len = offset + data_len;
	return pb;
}

static int multihash_matches(const peer_id_t *pid, const char *expected_hex)
{
	const uint8_t *mh = NULL;
	size_t mh_len = 0U;
	size_t expected_len = 0U;
	uint8_t *expected = hex_to_bytes(expected_hex, &expected_len);
	int same;

	same = (pid != NULL) && (peer_id_multihash_view(pid, &mh, &mh_len) == PEER_ID_OK) && (mh_len == expected_len) &&
	       (memcmp(mh, expected, expected_len) == 0);
	free(expected);
	return same;
}

typedef struct mldsa_vector
{
	const char *name;
	peer_id_mldsa_variant_t variant;
	const char *pkcs8_hex;
	const char *spki_prefix_hex;
	size_t spki_len;
	size_t sig_len;
	const char *peer_id_hex;
} mldsa_vector_t;

static const mldsa_vector_t VECTORS[] = {
	{"ML-DSA-44", PEER_ID_MLDSA_44, MLDSA_PKCS8_44_HEX, MLDSA_SPKI_PREFIX_44_HEX, 1334U, 2420U, MLDSA_PEER_ID_44_HEX},
	{"ML-DSA-65", PEER_ID_MLDSA_65, MLDSA_PKCS8_65_HEX, MLDSA_SPKI_PREFIX_65_HEX, 1974U, 3309U, MLDSA_PEER_ID_65_HEX},
	{"ML-DSA-87", PEER_ID_MLDSA_87, MLDSA_PKCS8_87_HEX, MLDSA_SPKI_PREFIX_87_HEX, 2614U, 4627U, MLDSA_PEER_ID_87_HEX},
};

static void label(char *out, size_t cap, const mldsa_vector_t *v, const char *what)
{
	(void)snprintf(out, cap, "%s %s", v->name, what);
}

static void run_vector(const mldsa_vector_t *v)
{
	char name[96];
	size_t seed_len = 0U;
	size_t pkcs8_len = 0U;
	size_t prefix_len = 0U;
	uint8_t *seed = hex_to_bytes(MLDSA_SEED_HEX, &seed_len);
	uint8_t *pkcs8 = hex_to_bytes(v->pkcs8_hex, &pkcs8_len);
	uint8_t *prefix = hex_to_bytes(v->spki_prefix_hex, &prefix_len);
	uint8_t encoded[PEER_ID_MLDSA_PKCS8_LEN];
	peer_id_mldsa_variant_t variant = PEER_ID_MLDSA_44;
	uint8_t *spki = NULL;
	size_t spki_len = 0U;
	uint8_t *pub_pb = NULL;
	size_t pub_pb_len = 0U;
	uint8_t *priv_pb = NULL;
	size_t priv_pb_len = 0U;
	peer_id_t *pid = NULL;
	uint8_t *sig = NULL;
	size_t sig_len = 0U;
	static const uint8_t msg[] = "noise-libp2p-static-key:";
	static const uint8_t other[] = "another message";

	memset(encoded, 0, sizeof(encoded));
	label(name, sizeof(name), v, "private key from seed matches Go");
	test_ok(name, (peer_id_mldsa_pkcs8_from_seed(v->variant, seed, encoded) == PEER_ID_OK) &&
			      (pkcs8_len == sizeof(encoded)) && (memcmp(encoded, pkcs8, pkcs8_len) == 0));

	label(name, sizeof(name), v, "private key check reports the variant");
	test_ok(name, (peer_id_mldsa_pkcs8_check(pkcs8, pkcs8_len, &variant) == PEER_ID_OK) && (variant == v->variant));

	label(name, sizeof(name), v, "public key has the RFC 9881 layout");
	test_ok(name, (peer_id_mldsa_spki_from_pkcs8(pkcs8, pkcs8_len, &spki, &spki_len) == PEER_ID_OK) &&
			      (spki != NULL) && (spki_len == v->spki_len) && (memcmp(spki, prefix, prefix_len) == 0));

	variant = PEER_ID_MLDSA_44;
	label(name, sizeof(name), v, "public key check reports the variant");
	test_ok(name, (spki != NULL) && (peer_id_mldsa_spki_check(spki, spki_len, &variant) == PEER_ID_OK) &&
			      (variant == v->variant));

	label(name, sizeof(name), v, "public key protobuf uses the PKIX type");
	test_ok(name, (peer_id_public_key_pb_from_private_raw(PEER_ID_KEY_PKCS8, pkcs8, pkcs8_len, &pub_pb, &pub_pb_len) ==
		       PEER_ID_OK) &&
			      (pub_pb != NULL) && (pub_pb_len == v->spki_len + 5U) && (pub_pb[0] == 0x08U) &&
			      (pub_pb[1] == KEY_TYPE_PKIX) && (pub_pb[2] == 0x12U));

	label(name, sizeof(name), v, "peer ID from public key matches Go");
	test_ok(name, (pub_pb != NULL) && (peer_id_new_from_public_key_pb(pub_pb, pub_pb_len, &pid) == PEER_ID_OK) &&
			      multihash_matches(pid, v->peer_id_hex));
	peer_id_free(pid);
	pid = NULL;

	priv_pb = key_pb(KEY_TYPE_PKCS8, pkcs8, pkcs8_len, &priv_pb_len);
	label(name, sizeof(name), v, "peer ID from private key matches Go");
	test_ok(name, (peer_id_new_from_private_key_pb(priv_pb, priv_pb_len, &pid) == PEER_ID_OK) &&
			      multihash_matches(pid, v->peer_id_hex));
	peer_id_free(pid);

	label(name, sizeof(name), v, "signature has the expected length");
	test_ok(name, (peer_id_mldsa_sign(pkcs8, pkcs8_len, msg, sizeof(msg) - 1U, &sig, &sig_len) == PEER_ID_OK) &&
			      (sig != NULL) && (sig_len == v->sig_len) && (peer_id_mldsa_signature_len(v->variant) == v->sig_len));

	label(name, sizeof(name), v, "signature verifies");
	test_ok(name, (sig != NULL) && (spki != NULL) &&
			      (peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, sig_len) == 1));

	label(name, sizeof(name), v, "signature does not verify for another message");
	test_ok(name, (sig != NULL) && (spki != NULL) &&
			      (peer_id_mldsa_verify(spki, spki_len, other, sizeof(other) - 1U, sig, sig_len) == 0));

	free(sig);
	free(priv_pb);
	free(pub_pb);
	free(spki);
	free(prefix);
	free(pkcs8);
	free(seed);
}

static void run_signature_rejection_tests(void)
{
	size_t pkcs8_len = 0U;
	uint8_t *pkcs8 = hex_to_bytes(MLDSA_PKCS8_65_HEX, &pkcs8_len);
	uint8_t *spki = NULL;
	size_t spki_len = 0U;
	uint8_t *sig = NULL;
	size_t sig_len = 0U;
	uint8_t *longer = NULL;
	static const uint8_t msg[] = "message";
	static const uint8_t go_msg[] = "libp2p";
	int ready;

	ready = (peer_id_mldsa_spki_from_pkcs8(pkcs8, pkcs8_len, &spki, &spki_len) == PEER_ID_OK) &&
		(peer_id_mldsa_sign(pkcs8, pkcs8_len, msg, sizeof(msg) - 1U, &sig, &sig_len) == PEER_ID_OK) && (sig_len > 10U);
	test_ok("rejection tests have a key and a signature", ready);
	if (ready == 0)
	{
		free(sig);
		free(spki);
		free(pkcs8);
		return;
	}

	test_ok("verify accepts Go's ML-DSA-65 signature",
		peer_id_mldsa_verify(spki, spki_len, go_msg, sizeof(go_msg) - 1U, MLDSA_GO_SIGNATURE_65,
				     sizeof(MLDSA_GO_SIGNATURE_65)) == 1);

	sig[10] ^= 0x01U;
	test_ok("verify rejects a damaged signature",
		peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, sig_len) == 0);
	sig[10] ^= 0x01U;
	test_ok("verify rejects a truncated signature",
		peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, sig_len - 1U) == 0);
	longer = (uint8_t *)calloc(sig_len + 1U, 1U);
	if (longer == NULL)
	{
		abort();
	}
	memcpy(longer, sig, sig_len);
	test_ok("verify rejects a signature with a trailing byte",
		peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, longer, sig_len + 1U) == 0);
	test_ok("verify rejects an empty signature",
		peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, 0U) == 0);
	test_ok("verify rejects a truncated public key",
		peer_id_mldsa_verify(spki, spki_len - 1U, msg, sizeof(msg) - 1U, sig, sig_len) == 0);
	test_ok("the intact signature still verifies",
		peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, sig_len) == 1);

	free(longer);
	free(sig);
	free(spki);
	free(pkcs8);
}

static int public_pb_rejected(uint8_t type, const uint8_t *data, size_t data_len)
{
	size_t pb_len = 0U;
	uint8_t *pb = key_pb(type, data, data_len, &pb_len);
	peer_id_t *pid = NULL;
	peer_id_error_t status = peer_id_new_from_public_key_pb(pb, pb_len, &pid);

	peer_id_free(pid);
	free(pb);
	return status != PEER_ID_OK;
}

static int private_pb_rejected(uint8_t type, const uint8_t *data, size_t data_len)
{
	size_t pb_len = 0U;
	uint8_t *pb = key_pb(type, data, data_len, &pb_len);
	peer_id_t *pid = NULL;
	peer_id_error_t status = peer_id_new_from_private_key_pb(pb, pb_len, &pid);

	peer_id_free(pid);
	free(pb);
	return status != PEER_ID_OK;
}

static void run_encoding_rejection_tests(void)
{
	static const char ed25519_spki_hex[] =
		"302a300506032b6570032100" "0000000000000000000000000000000000000000000000000000000000000000";
	size_t pkcs8_len = 0U;
	uint8_t *pkcs8 = hex_to_bytes(MLDSA_PKCS8_65_HEX, &pkcs8_len);
	size_t ed_len = 0U;
	uint8_t *ed = hex_to_bytes(ed25519_spki_hex, &ed_len);
	uint8_t *spki = NULL;
	size_t spki_len = 0U;
	uint8_t *changed = NULL;
	uint8_t bad_pkcs8[PEER_ID_MLDSA_PKCS8_LEN + 1U];
	peer_id_mldsa_variant_t variant = PEER_ID_MLDSA_65;

	if (peer_id_mldsa_spki_from_pkcs8(pkcs8, pkcs8_len, &spki, &spki_len) != PEER_ID_OK)
	{
		test_ok("encoding rejection tests have a public key", 0);
		free(ed);
		free(pkcs8);
		return;
	}
	changed = (uint8_t *)calloc(spki_len + 2U, 1U);
	if (changed == NULL)
	{
		abort();
	}

	test_ok("the intact public key is accepted", public_pb_rejected(KEY_TYPE_PKIX, spki, spki_len) == 0);

	memcpy(changed, spki, spki_len);
	test_ok("public key with a trailing byte is rejected", public_pb_rejected(KEY_TYPE_PKIX, changed, spki_len + 1U));
	test_ok("truncated public key is rejected", public_pb_rejected(KEY_TYPE_PKIX, spki, spki_len - 1U));

	/* 30 0d 06 09 <oid> 05 00 in place of 30 0b 06 09 <oid>, outer length raised by two */
	changed[0] = 0x30U;
	changed[1] = 0x82U;
	changed[2] = (uint8_t)((spki_len - 4U + 2U) >> 8U);
	changed[3] = (uint8_t)(spki_len - 4U + 2U);
	changed[4] = 0x30U;
	changed[5] = 0x0dU;
	memcpy(changed + 6U, spki + 6U, 11U);
	changed[17] = 0x05U;
	changed[18] = 0x00U;
	memcpy(changed + 19U, spki + 17U, spki_len - 17U);
	test_ok("public key with NULL parameters is rejected", public_pb_rejected(KEY_TYPE_PKIX, changed, spki_len + 2U));

	/* the ML-DSA-65 key relabelled as ML-DSA-44 */
	memcpy(changed, spki, spki_len);
	changed[16] = 0x11U;
	test_ok("public key with another parameter set's OID is rejected",
		public_pb_rejected(KEY_TYPE_PKIX, changed, spki_len));

	test_ok("an Ed25519 key in the PKIX container is rejected", public_pb_rejected(KEY_TYPE_PKIX, ed, ed_len));
	test_ok("PKCS8 as a public key type is rejected (public key data)",
		public_pb_rejected(KEY_TYPE_PKCS8, spki, spki_len));
	test_ok("PKCS8 as a public key type is rejected (private key data)",
		public_pb_rejected(KEY_TYPE_PKCS8, pkcs8, pkcs8_len));
	test_ok("an undefined key type is rejected", public_pb_rejected((uint8_t)0x42U, spki, spki_len));

	test_ok("the intact private key is accepted", private_pb_rejected(KEY_TYPE_PKCS8, pkcs8, pkcs8_len) == 0);
	memset(bad_pkcs8, 0, sizeof(bad_pkcs8));
	memcpy(bad_pkcs8, pkcs8, pkcs8_len);
	test_ok("private key with a trailing byte is rejected",
		private_pb_rejected(KEY_TYPE_PKCS8, bad_pkcs8, pkcs8_len + 1U) &&
			(peer_id_mldsa_pkcs8_check(bad_pkcs8, pkcs8_len + 1U, &variant) != PEER_ID_OK));
	test_ok("truncated private key is rejected", private_pb_rejected(KEY_TYPE_PKCS8, pkcs8, pkcs8_len - 1U));
	bad_pkcs8[16] = 0x14U;
	test_ok("private key with an unknown OID is rejected", private_pb_rejected(KEY_TYPE_PKCS8, bad_pkcs8, pkcs8_len));
	test_ok("PKIX as a private key type is rejected", private_pb_rejected(KEY_TYPE_PKIX, pkcs8, pkcs8_len));
	test_ok("a public key in the PKCS8 container is rejected", private_pb_rejected(KEY_TYPE_PKCS8, spki, spki_len));

	free(changed);
	free(spki);
	free(ed);
	free(pkcs8);
}

static void run_generation_tests(void)
{
	uint8_t a[PEER_ID_MLDSA_PKCS8_LEN];
	uint8_t b[PEER_ID_MLDSA_PKCS8_LEN];
	uint8_t *spki = NULL;
	size_t spki_len = 0U;
	uint8_t *sig = NULL;
	size_t sig_len = 0U;
	peer_id_mldsa_variant_t variant = PEER_ID_MLDSA_44;
	static const uint8_t msg[] = "generated";
	int generated;

	memset(a, 0, sizeof(a));
	memset(b, 0, sizeof(b));
	generated = (peer_id_mldsa_generate_pkcs8(PEER_ID_MLDSA_65, a) == PEER_ID_OK) &&
		    (peer_id_mldsa_generate_pkcs8(PEER_ID_MLDSA_65, b) == PEER_ID_OK);
	test_ok("two generated keys differ", generated && (memcmp(a, b, sizeof(a)) != 0));
	test_ok("a generated key is a valid ML-DSA-65 private key",
		generated && (peer_id_mldsa_pkcs8_check(a, sizeof(a), &variant) == PEER_ID_OK) && (variant == PEER_ID_MLDSA_65));
	test_ok("a generated key signs and verifies",
		generated && (peer_id_mldsa_spki_from_pkcs8(a, sizeof(a), &spki, &spki_len) == PEER_ID_OK) &&
			(peer_id_mldsa_sign(a, sizeof(a), msg, sizeof(msg) - 1U, &sig, &sig_len) == PEER_ID_OK) &&
			(peer_id_mldsa_verify(spki, spki_len, msg, sizeof(msg) - 1U, sig, sig_len) == 1));
	test_ok("an unknown variant is rejected",
		peer_id_mldsa_generate_pkcs8((peer_id_mldsa_variant_t)99, a) != PEER_ID_OK);
	free(sig);
	free(spki);
}

int main(void)
{
	size_t i;

	for (i = 0U; i < (sizeof(VECTORS) / sizeof(VECTORS[0])); ++i)
	{
		run_vector(&VECTORS[i]);
	}
	run_signature_rejection_tests();
	run_encoding_rejection_tests();
	run_generation_tests();

	if (g_failures != 0)
	{
		printf("%d test(s) failed\n", g_failures);
		return 1;
	}
	return 0;
}
