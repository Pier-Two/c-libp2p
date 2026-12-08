#ifndef LIBP2P_MLDSA_CONFIG_H
#define LIBP2P_MLDSA_CONFIG_H

/*
 * Build configuration of the vendored mldsa-native (external/mldsa-native)
 * for libp2p identity keys: all three parameter sets in one translation
 * unit, the portable C backend, and randomness from the operating system.
 * Options not set here keep the defaults of mldsa-native.
 */

#define MLD_CONFIG_NAMESPACE_PREFIX libp2p_mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "src/sys.h"

/* Defined in peer_id_mldsa.c. Returns 0 on success. */
int peer_id_mldsa_internal_randombytes(uint8_t *out, size_t len);

static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
	return peer_id_mldsa_internal_randombytes(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* LIBP2P_MLDSA_CONFIG_H */
