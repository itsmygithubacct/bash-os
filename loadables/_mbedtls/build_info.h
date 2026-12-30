/* _mbedtls/build_info.h — minimal version metadata (Stage 19.A.4).
 *
 * Upstream's vendor/mbedtls/include/mbedtls/build_info.h chains into
 * mbedtls_config.h + config_adjust_x509.h + config_adjust_ssl.h +
 * the rest of the TLS feature web. For 19.A.4 we hardcode just the
 * version macros + force MBEDTLS_VERSION_C so upstream version.c
 * compiles standalone. Stage 19.B replaces this with the upstream
 * tree once the full mbedTLS subset is vendored.
 *
 * Mirror of vendor/mbedtls/include/mbedtls/build_info.h:42-50.
 */
#ifndef MBEDTLS_BUILD_INFO_H
#define MBEDTLS_BUILD_INFO_H

#define MBEDTLS_VERSION_MAJOR  4
#define MBEDTLS_VERSION_MINOR  1
#define MBEDTLS_VERSION_PATCH  2
#define MBEDTLS_VERSION_NUMBER         0x04010200
#define MBEDTLS_VERSION_STRING         "4.1.2"
#define MBEDTLS_VERSION_STRING_FULL    "Mbed TLS 4.1.2"

#define MBEDTLS_VERSION_C

/* The names that upstream's tf-psa-crypto/build_info.h gives to processors and
 * to the compiler. Without them the faster code for each is left out. */
#if defined(__aarch64__)
#define MBEDTLS_ARCH_IS_ARM64
#elif defined(__arm__)
#define MBEDTLS_ARCH_IS_ARM32
#elif defined(__x86_64__)
#define MBEDTLS_ARCH_IS_X64
#elif defined(__i386__)
#define MBEDTLS_ARCH_IS_X86
#endif
#if defined(__ARM_ARCH) && defined(__ARM_ARCH_PROFILE)
#if __ARM_ARCH >= 8 && __ARM_ARCH_PROFILE == 'A'
#define MBEDTLS_ARCH_IS_ARMV8_A
#endif
#endif
#if defined(__GNUC__) && !defined(__clang__)
#define MBEDTLS_COMPILER_IS_GCC
#define MBEDTLS_GCC_VERSION (__GNUC__ * 10000 + __GNUC_MINOR__ * 100 + __GNUC_PATCHLEVEL__)
#endif

#include "mbedtls_config.h"
#include "crypto_config.h"
#if defined(TF_PSA_CRYPTO_INCLUDE_AFTER_RAW_CONFIG)
#include TF_PSA_CRYPTO_INCLUDE_AFTER_RAW_CONFIG
#endif

#endif /* MBEDTLS_BUILD_INFO_H */
