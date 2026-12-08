#ifndef LIBP2P_MLDSA_NATIVE_ALL_H
#define LIBP2P_MLDSA_NATIVE_ALL_H

/* The mldsa-native API for all three parameter sets. */

#define MLD_CONFIG_FILE "libp2p_mldsa_config.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#endif /* LIBP2P_MLDSA_NATIVE_ALL_H */
