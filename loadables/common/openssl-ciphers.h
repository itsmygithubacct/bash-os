/* SPDX-License-Identifier: MIT */
/* The command ciphers of the openssl builtin: which cipher suites a list in
   the format of ciphers(1) stands for. */
#ifndef OPENSSL_CIPHERS_H
#define OPENSSL_CIPHERS_H

/* The suites in the order of preference; the last field is 1 for one that is
   only used when it is asked for. */
static const struct og_suite { unsigned number; const char *name, *standard, *version, *exchange, *sign, *cipher, *mac; int off; } og_suites[] = {
    { 0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", "TLSv1.3", "any", "any", "AESGCM(256)", "AEAD", 0 },
    { 0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "TLSv1.3", "any", "any", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "TLSv1.3", "any", "any", "AESGCM(128)", "AEAD", 0 },
    { 0x1304, "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256", "TLSv1.3", "any", "any", "AESCCM(128)", "AEAD", 1 },
    { 0x1305, "TLS_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256", "TLSv1.3", "any", "any", "AESCCM8(128)", "AEAD", 1 },
    { 0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLSv1.2", "ECDH", "ECDSA", "AESGCM(256)", "AEAD", 0 },
    { 0xc030, "ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLSv1.2", "ECDH", "RSA", "AESGCM(256)", "AEAD", 0 },
    { 0x00a3, "DHE-DSS-AES256-GCM-SHA384", "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "TLSv1.2", "DH", "DSS", "AESGCM(256)", "AEAD", 1 },
    { 0x009f, "DHE-RSA-AES256-GCM-SHA384", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLSv1.2", "DH", "RSA", "AESGCM(256)", "AEAD", 0 },
    { 0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "ECDH", "ECDSA", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "ECDH", "RSA", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xccaa, "DHE-RSA-CHACHA20-POLY1305", "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "DH", "RSA", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xc0ad, "ECDHE-ECDSA-AES256-CCM", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "TLSv1.2", "ECDH", "ECDSA", "AESCCM(256)", "AEAD", 1 },
    { 0xc09f, "DHE-RSA-AES256-CCM", "TLS_DHE_RSA_WITH_AES_256_CCM", "TLSv1.2", "DH", "RSA", "AESCCM(256)", "AEAD", 1 },
    { 0xc05d, "ECDHE-ECDSA-ARIA256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "ECDH", "ECDSA", "ARIAGCM(256)", "AEAD", 1 },
    { 0xc061, "ECDHE-ARIA256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "ECDH", "RSA", "ARIAGCM(256)", "AEAD", 1 },
    { 0xc057, "DHE-DSS-ARIA256-GCM-SHA384", "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "DH", "DSS", "ARIAGCM(256)", "AEAD", 1 },
    { 0xc053, "DHE-RSA-ARIA256-GCM-SHA384", "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "DH", "RSA", "ARIAGCM(256)", "AEAD", 1 },
    { 0x00a7, "ADH-AES256-GCM-SHA384", "TLS_DH_anon_WITH_AES_256_GCM_SHA384", "TLSv1.2", "DH", "None", "AESGCM(256)", "AEAD", 1 },
    { 0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLSv1.2", "ECDH", "ECDSA", "AESGCM(128)", "AEAD", 0 },
    { 0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2", "ECDH", "RSA", "AESGCM(128)", "AEAD", 0 },
    { 0x00a2, "DHE-DSS-AES128-GCM-SHA256", "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "TLSv1.2", "DH", "DSS", "AESGCM(128)", "AEAD", 1 },
    { 0x009e, "DHE-RSA-AES128-GCM-SHA256", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2", "DH", "RSA", "AESGCM(128)", "AEAD", 0 },
    { 0xc0ac, "ECDHE-ECDSA-AES128-CCM", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "TLSv1.2", "ECDH", "ECDSA", "AESCCM(128)", "AEAD", 1 },
    { 0xc09e, "DHE-RSA-AES128-CCM", "TLS_DHE_RSA_WITH_AES_128_CCM", "TLSv1.2", "DH", "RSA", "AESCCM(128)", "AEAD", 1 },
    { 0xc05c, "ECDHE-ECDSA-ARIA128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "ECDH", "ECDSA", "ARIAGCM(128)", "AEAD", 1 },
    { 0xc060, "ECDHE-ARIA128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "ECDH", "RSA", "ARIAGCM(128)", "AEAD", 1 },
    { 0xc056, "DHE-DSS-ARIA128-GCM-SHA256", "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "DH", "DSS", "ARIAGCM(128)", "AEAD", 1 },
    { 0xc052, "DHE-RSA-ARIA128-GCM-SHA256", "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "DH", "RSA", "ARIAGCM(128)", "AEAD", 1 },
    { 0x00a6, "ADH-AES128-GCM-SHA256", "TLS_DH_anon_WITH_AES_128_GCM_SHA256", "TLSv1.2", "DH", "None", "AESGCM(128)", "AEAD", 1 },
    { 0xc0af, "ECDHE-ECDSA-AES256-CCM8", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "TLSv1.2", "ECDH", "ECDSA", "AESCCM8(256)", "AEAD", 1 },
    { 0xc0ae, "ECDHE-ECDSA-AES128-CCM8", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "TLSv1.2", "ECDH", "ECDSA", "AESCCM8(128)", "AEAD", 1 },
    { 0xc0a3, "DHE-RSA-AES256-CCM8", "TLS_DHE_RSA_WITH_AES_256_CCM_8", "TLSv1.2", "DH", "RSA", "AESCCM8(256)", "AEAD", 1 },
    { 0xc0a2, "DHE-RSA-AES128-CCM8", "TLS_DHE_RSA_WITH_AES_128_CCM_8", "TLSv1.2", "DH", "RSA", "AESCCM8(128)", "AEAD", 1 },
    { 0xc024, "ECDHE-ECDSA-AES256-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "TLSv1.2", "ECDH", "ECDSA", "AES(256)", "SHA384", 0 },
    { 0xc028, "ECDHE-RSA-AES256-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "TLSv1.2", "ECDH", "RSA", "AES(256)", "SHA384", 0 },
    { 0x006b, "DHE-RSA-AES256-SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "TLSv1.2", "DH", "RSA", "AES(256)", "SHA256", 0 },
    { 0x006a, "DHE-DSS-AES256-SHA256", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "TLSv1.2", "DH", "DSS", "AES(256)", "SHA256", 1 },
    { 0xc073, "ECDHE-ECDSA-CAMELLIA256-SHA384", "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1.2", "ECDH", "ECDSA", "Camellia(256)", "SHA384", 1 },
    { 0xc077, "ECDHE-RSA-CAMELLIA256-SHA384", "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1.2", "ECDH", "RSA", "Camellia(256)", "SHA384", 1 },
    { 0x00c4, "DHE-RSA-CAMELLIA256-SHA256", "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "TLSv1.2", "DH", "RSA", "Camellia(256)", "SHA256", 1 },
    { 0x00c3, "DHE-DSS-CAMELLIA256-SHA256", "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", "TLSv1.2", "DH", "DSS", "Camellia(256)", "SHA256", 1 },
    { 0x006d, "ADH-AES256-SHA256", "TLS_DH_anon_WITH_AES_256_CBC_SHA256", "TLSv1.2", "DH", "None", "AES(256)", "SHA256", 1 },
    { 0x00c5, "ADH-CAMELLIA256-SHA256", "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", "TLSv1.2", "DH", "None", "Camellia(256)", "SHA256", 1 },
    { 0xc023, "ECDHE-ECDSA-AES128-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLSv1.2", "ECDH", "ECDSA", "AES(128)", "SHA256", 0 },
    { 0xc027, "ECDHE-RSA-AES128-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLSv1.2", "ECDH", "RSA", "AES(128)", "SHA256", 0 },
    { 0x0067, "DHE-RSA-AES128-SHA256", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "TLSv1.2", "DH", "RSA", "AES(128)", "SHA256", 0 },
    { 0x0040, "DHE-DSS-AES128-SHA256", "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "TLSv1.2", "DH", "DSS", "AES(128)", "SHA256", 1 },
    { 0xc072, "ECDHE-ECDSA-CAMELLIA128-SHA256", "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "ECDH", "ECDSA", "Camellia(128)", "SHA256", 1 },
    { 0xc076, "ECDHE-RSA-CAMELLIA128-SHA256", "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "ECDH", "RSA", "Camellia(128)", "SHA256", 1 },
    { 0x00be, "DHE-RSA-CAMELLIA128-SHA256", "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "DH", "RSA", "Camellia(128)", "SHA256", 1 },
    { 0x00bd, "DHE-DSS-CAMELLIA128-SHA256", "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "DH", "DSS", "Camellia(128)", "SHA256", 1 },
    { 0x006c, "ADH-AES128-SHA256", "TLS_DH_anon_WITH_AES_128_CBC_SHA256", "TLSv1.2", "DH", "None", "AES(128)", "SHA256", 1 },
    { 0x00bf, "ADH-CAMELLIA128-SHA256", "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "DH", "None", "Camellia(128)", "SHA256", 1 },
    { 0xc00a, "ECDHE-ECDSA-AES256-SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLSv1", "ECDH", "ECDSA", "AES(256)", "SHA1", 0 },
    { 0xc014, "ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "TLSv1", "ECDH", "RSA", "AES(256)", "SHA1", 0 },
    { 0x0039, "DHE-RSA-AES256-SHA", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "SSLv3", "DH", "RSA", "AES(256)", "SHA1", 0 },
    { 0x0038, "DHE-DSS-AES256-SHA", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "SSLv3", "DH", "DSS", "AES(256)", "SHA1", 1 },
    { 0x0088, "DHE-RSA-CAMELLIA256-SHA", "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "SSLv3", "DH", "RSA", "Camellia(256)", "SHA1", 1 },
    { 0x0087, "DHE-DSS-CAMELLIA256-SHA", "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", "SSLv3", "DH", "DSS", "Camellia(256)", "SHA1", 1 },
    { 0xc019, "AECDH-AES256-SHA", "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "TLSv1", "ECDH", "None", "AES(256)", "SHA1", 1 },
    { 0x003a, "ADH-AES256-SHA", "TLS_DH_anon_WITH_AES_256_CBC_SHA", "SSLv3", "DH", "None", "AES(256)", "SHA1", 1 },
    { 0x0089, "ADH-CAMELLIA256-SHA", "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", "SSLv3", "DH", "None", "Camellia(256)", "SHA1", 1 },
    { 0xc009, "ECDHE-ECDSA-AES128-SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLSv1", "ECDH", "ECDSA", "AES(128)", "SHA1", 0 },
    { 0xc013, "ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLSv1", "ECDH", "RSA", "AES(128)", "SHA1", 0 },
    { 0x0033, "DHE-RSA-AES128-SHA", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "SSLv3", "DH", "RSA", "AES(128)", "SHA1", 0 },
    { 0x0032, "DHE-DSS-AES128-SHA", "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "SSLv3", "DH", "DSS", "AES(128)", "SHA1", 1 },
    { 0x0045, "DHE-RSA-CAMELLIA128-SHA", "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "SSLv3", "DH", "RSA", "Camellia(128)", "SHA1", 1 },
    { 0x0044, "DHE-DSS-CAMELLIA128-SHA", "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", "SSLv3", "DH", "DSS", "Camellia(128)", "SHA1", 1 },
    { 0xc018, "AECDH-AES128-SHA", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "TLSv1", "ECDH", "None", "AES(128)", "SHA1", 1 },
    { 0x0034, "ADH-AES128-SHA", "TLS_DH_anon_WITH_AES_128_CBC_SHA", "SSLv3", "DH", "None", "AES(128)", "SHA1", 1 },
    { 0x0046, "ADH-CAMELLIA128-SHA", "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", "SSLv3", "DH", "None", "Camellia(128)", "SHA1", 1 },
    { 0xc006, "ECDHE-ECDSA-NULL-SHA", "TLS_ECDHE_ECDSA_WITH_NULL_SHA", "TLSv1", "ECDH", "ECDSA", "None", "SHA1", 0 },
    { 0xc010, "ECDHE-RSA-NULL-SHA", "TLS_ECDHE_RSA_WITH_NULL_SHA", "TLSv1", "ECDH", "RSA", "None", "SHA1", 0 },
    { 0x00ad, "RSA-PSK-AES256-GCM-SHA384", "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", "TLSv1.2", "RSAPSK", "RSA", "AESGCM(256)", "AEAD", 0 },
    { 0x00ab, "DHE-PSK-AES256-GCM-SHA384", "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "TLSv1.2", "DHEPSK", "PSK", "AESGCM(256)", "AEAD", 0 },
    { 0xccae, "RSA-PSK-CHACHA20-POLY1305", "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "RSAPSK", "RSA", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xccad, "DHE-PSK-CHACHA20-POLY1305", "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "DHEPSK", "PSK", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xccac, "ECDHE-PSK-CHACHA20-POLY1305", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "ECDHEPSK", "PSK", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xc0a7, "DHE-PSK-AES256-CCM", "TLS_DHE_PSK_WITH_AES_256_CCM", "TLSv1.2", "DHEPSK", "PSK", "AESCCM(256)", "AEAD", 1 },
    { 0xc06f, "RSA-PSK-ARIA256-GCM-SHA384", "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "RSAPSK", "RSA", "ARIAGCM(256)", "AEAD", 1 },
    { 0xc06d, "DHE-PSK-ARIA256-GCM-SHA384", "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "DHEPSK", "PSK", "ARIAGCM(256)", "AEAD", 1 },
    { 0x009d, "AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLSv1.2", "RSA", "RSA", "AESGCM(256)", "AEAD", 0 },
    { 0xc09d, "AES256-CCM", "TLS_RSA_WITH_AES_256_CCM", "TLSv1.2", "RSA", "RSA", "AESCCM(256)", "AEAD", 1 },
    { 0xc051, "ARIA256-GCM-SHA384", "TLS_RSA_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "RSA", "RSA", "ARIAGCM(256)", "AEAD", 1 },
    { 0x00a9, "PSK-AES256-GCM-SHA384", "TLS_PSK_WITH_AES_256_GCM_SHA384", "TLSv1.2", "PSK", "PSK", "AESGCM(256)", "AEAD", 0 },
    { 0xccab, "PSK-CHACHA20-POLY1305", "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "TLSv1.2", "PSK", "PSK", "CHACHA20/POLY1305(256)", "AEAD", 0 },
    { 0xc0a5, "PSK-AES256-CCM", "TLS_PSK_WITH_AES_256_CCM", "TLSv1.2", "PSK", "PSK", "AESCCM(256)", "AEAD", 1 },
    { 0xc06b, "PSK-ARIA256-GCM-SHA384", "TLS_PSK_WITH_ARIA_256_GCM_SHA384", "TLSv1.2", "PSK", "PSK", "ARIAGCM(256)", "AEAD", 1 },
    { 0x00ac, "RSA-PSK-AES128-GCM-SHA256", "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "TLSv1.2", "RSAPSK", "RSA", "AESGCM(128)", "AEAD", 0 },
    { 0x00aa, "DHE-PSK-AES128-GCM-SHA256", "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "TLSv1.2", "DHEPSK", "PSK", "AESGCM(128)", "AEAD", 0 },
    { 0xc0a6, "DHE-PSK-AES128-CCM", "TLS_DHE_PSK_WITH_AES_128_CCM", "TLSv1.2", "DHEPSK", "PSK", "AESCCM(128)", "AEAD", 1 },
    { 0xc06e, "RSA-PSK-ARIA128-GCM-SHA256", "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "RSAPSK", "RSA", "ARIAGCM(128)", "AEAD", 1 },
    { 0xc06c, "DHE-PSK-ARIA128-GCM-SHA256", "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "DHEPSK", "PSK", "ARIAGCM(128)", "AEAD", 1 },
    { 0x009c, "AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2", "RSA", "RSA", "AESGCM(128)", "AEAD", 0 },
    { 0xc09c, "AES128-CCM", "TLS_RSA_WITH_AES_128_CCM", "TLSv1.2", "RSA", "RSA", "AESCCM(128)", "AEAD", 1 },
    { 0xc050, "ARIA128-GCM-SHA256", "TLS_RSA_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "RSA", "RSA", "ARIAGCM(128)", "AEAD", 1 },
    { 0x00a8, "PSK-AES128-GCM-SHA256", "TLS_PSK_WITH_AES_128_GCM_SHA256", "TLSv1.2", "PSK", "PSK", "AESGCM(128)", "AEAD", 0 },
    { 0xc0a4, "PSK-AES128-CCM", "TLS_PSK_WITH_AES_128_CCM", "TLSv1.2", "PSK", "PSK", "AESCCM(128)", "AEAD", 1 },
    { 0xc06a, "PSK-ARIA128-GCM-SHA256", "TLS_PSK_WITH_ARIA_128_GCM_SHA256", "TLSv1.2", "PSK", "PSK", "ARIAGCM(128)", "AEAD", 1 },
    { 0xc0ab, "DHE-PSK-AES256-CCM8", "TLS_PSK_DHE_WITH_AES_256_CCM_8", "TLSv1.2", "DHEPSK", "PSK", "AESCCM8(256)", "AEAD", 1 },
    { 0xc0aa, "DHE-PSK-AES128-CCM8", "TLS_PSK_DHE_WITH_AES_128_CCM_8", "TLSv1.2", "DHEPSK", "PSK", "AESCCM8(128)", "AEAD", 1 },
    { 0xc0a1, "AES256-CCM8", "TLS_RSA_WITH_AES_256_CCM_8", "TLSv1.2", "RSA", "RSA", "AESCCM8(256)", "AEAD", 1 },
    { 0xc0a0, "AES128-CCM8", "TLS_RSA_WITH_AES_128_CCM_8", "TLSv1.2", "RSA", "RSA", "AESCCM8(128)", "AEAD", 1 },
    { 0xc0a9, "PSK-AES256-CCM8", "TLS_PSK_WITH_AES_256_CCM_8", "TLSv1.2", "PSK", "PSK", "AESCCM8(256)", "AEAD", 1 },
    { 0xc0a8, "PSK-AES128-CCM8", "TLS_PSK_WITH_AES_128_CCM_8", "TLSv1.2", "PSK", "PSK", "AESCCM8(128)", "AEAD", 1 },
    { 0x003d, "AES256-SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA256", "TLSv1.2", "RSA", "RSA", "AES(256)", "SHA256", 0 },
    { 0x00c0, "CAMELLIA256-SHA256", "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "TLSv1.2", "RSA", "RSA", "Camellia(256)", "SHA256", 1 },
    { 0x003c, "AES128-SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256", "TLSv1.2", "RSA", "RSA", "AES(128)", "SHA256", 0 },
    { 0x00ba, "CAMELLIA128-SHA256", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1.2", "RSA", "RSA", "Camellia(128)", "SHA256", 1 },
    { 0xc015, "AECDH-NULL-SHA", "TLS_ECDH_anon_WITH_NULL_SHA", "TLSv1", "ECDH", "None", "None", "SHA1", 0 },
    { 0xc038, "ECDHE-PSK-AES256-CBC-SHA384", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "TLSv1", "ECDHEPSK", "PSK", "AES(256)", "SHA384", 0 },
    { 0xc036, "ECDHE-PSK-AES256-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "TLSv1", "ECDHEPSK", "PSK", "AES(256)", "SHA1", 0 },
    { 0xc022, "SRP-DSS-AES-256-CBC-SHA", "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA", "SSLv3", "SRP", "DSS", "AES(256)", "SHA1", 1 },
    { 0x003b, "NULL-SHA256", "TLS_RSA_WITH_NULL_SHA256", "TLSv1.2", "RSA", "RSA", "None", "SHA256", 0 },
    { 0xc021, "SRP-RSA-AES-256-CBC-SHA", "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", "SSLv3", "SRP", "RSA", "AES(256)", "SHA1", 0 },
    { 0xc020, "SRP-AES-256-CBC-SHA", "TLS_SRP_SHA_WITH_AES_256_CBC_SHA", "SSLv3", "SRP", "SRP", "AES(256)", "SHA1", 0 },
    { 0x00b7, "RSA-PSK-AES256-CBC-SHA384", "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", "TLSv1", "RSAPSK", "RSA", "AES(256)", "SHA384", 0 },
    { 0x00b3, "DHE-PSK-AES256-CBC-SHA384", "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", "TLSv1", "DHEPSK", "PSK", "AES(256)", "SHA384", 0 },
    { 0x0095, "RSA-PSK-AES256-CBC-SHA", "TLS_RSA_PSK_WITH_AES_256_CBC_SHA", "SSLv3", "RSAPSK", "RSA", "AES(256)", "SHA1", 0 },
    { 0x0091, "DHE-PSK-AES256-CBC-SHA", "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "SSLv3", "DHEPSK", "PSK", "AES(256)", "SHA1", 0 },
    { 0xc09b, "ECDHE-PSK-CAMELLIA256-SHA384", "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1", "ECDHEPSK", "PSK", "Camellia(256)", "SHA384", 1 },
    { 0xc099, "RSA-PSK-CAMELLIA256-SHA384", "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1", "RSAPSK", "RSA", "Camellia(256)", "SHA384", 1 },
    { 0xc097, "DHE-PSK-CAMELLIA256-SHA384", "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1", "DHEPSK", "PSK", "Camellia(256)", "SHA384", 1 },
    { 0x0035, "AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", "SSLv3", "RSA", "RSA", "AES(256)", "SHA1", 0 },
    { 0x0084, "CAMELLIA256-SHA", "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "SSLv3", "RSA", "RSA", "Camellia(256)", "SHA1", 1 },
    { 0x00af, "PSK-AES256-CBC-SHA384", "TLS_PSK_WITH_AES_256_CBC_SHA384", "TLSv1", "PSK", "PSK", "AES(256)", "SHA384", 0 },
    { 0x008d, "PSK-AES256-CBC-SHA", "TLS_PSK_WITH_AES_256_CBC_SHA", "SSLv3", "PSK", "PSK", "AES(256)", "SHA1", 0 },
    { 0xc095, "PSK-CAMELLIA256-SHA384", "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384", "TLSv1", "PSK", "PSK", "Camellia(256)", "SHA384", 1 },
    { 0xc037, "ECDHE-PSK-AES128-CBC-SHA256", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "TLSv1", "ECDHEPSK", "PSK", "AES(128)", "SHA256", 0 },
    { 0xc035, "ECDHE-PSK-AES128-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "TLSv1", "ECDHEPSK", "PSK", "AES(128)", "SHA1", 0 },
    { 0xc01f, "SRP-DSS-AES-128-CBC-SHA", "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA", "SSLv3", "SRP", "DSS", "AES(128)", "SHA1", 1 },
    { 0xc01e, "SRP-RSA-AES-128-CBC-SHA", "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", "SSLv3", "SRP", "RSA", "AES(128)", "SHA1", 0 },
    { 0xc01d, "SRP-AES-128-CBC-SHA", "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "SSLv3", "SRP", "SRP", "AES(128)", "SHA1", 0 },
    { 0x00b6, "RSA-PSK-AES128-CBC-SHA256", "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "TLSv1", "RSAPSK", "RSA", "AES(128)", "SHA256", 0 },
    { 0x00b2, "DHE-PSK-AES128-CBC-SHA256", "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "TLSv1", "DHEPSK", "PSK", "AES(128)", "SHA256", 0 },
    { 0x0094, "RSA-PSK-AES128-CBC-SHA", "TLS_RSA_PSK_WITH_AES_128_CBC_SHA", "SSLv3", "RSAPSK", "RSA", "AES(128)", "SHA1", 0 },
    { 0x0090, "DHE-PSK-AES128-CBC-SHA", "TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "SSLv3", "DHEPSK", "PSK", "AES(128)", "SHA1", 0 },
    { 0xc09a, "ECDHE-PSK-CAMELLIA128-SHA256", "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1", "ECDHEPSK", "PSK", "Camellia(128)", "SHA256", 1 },
    { 0xc098, "RSA-PSK-CAMELLIA128-SHA256", "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1", "RSAPSK", "RSA", "Camellia(128)", "SHA256", 1 },
    { 0xc096, "DHE-PSK-CAMELLIA128-SHA256", "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1", "DHEPSK", "PSK", "Camellia(128)", "SHA256", 1 },
    { 0x002f, "AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", "SSLv3", "RSA", "RSA", "AES(128)", "SHA1", 0 },
    { 0x0041, "CAMELLIA128-SHA", "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "SSLv3", "RSA", "RSA", "Camellia(128)", "SHA1", 1 },
    { 0x00ae, "PSK-AES128-CBC-SHA256", "TLS_PSK_WITH_AES_128_CBC_SHA256", "TLSv1", "PSK", "PSK", "AES(128)", "SHA256", 0 },
    { 0x008c, "PSK-AES128-CBC-SHA", "TLS_PSK_WITH_AES_128_CBC_SHA", "SSLv3", "PSK", "PSK", "AES(128)", "SHA1", 0 },
    { 0xc094, "PSK-CAMELLIA128-SHA256", "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256", "TLSv1", "PSK", "PSK", "Camellia(128)", "SHA256", 1 },
    { 0xc03b, "ECDHE-PSK-NULL-SHA384", "TLS_ECDHE_PSK_WITH_NULL_SHA384", "TLSv1", "ECDHEPSK", "PSK", "None", "SHA384", 0 },
    { 0xc03a, "ECDHE-PSK-NULL-SHA256", "TLS_ECDHE_PSK_WITH_NULL_SHA256", "TLSv1", "ECDHEPSK", "PSK", "None", "SHA256", 0 },
    { 0xc039, "ECDHE-PSK-NULL-SHA", "TLS_ECDHE_PSK_WITH_NULL_SHA", "TLSv1", "ECDHEPSK", "PSK", "None", "SHA1", 0 },
    { 0x00b9, "RSA-PSK-NULL-SHA384", "TLS_RSA_PSK_WITH_NULL_SHA384", "TLSv1", "RSAPSK", "RSA", "None", "SHA384", 0 },
    { 0x00b8, "RSA-PSK-NULL-SHA256", "TLS_RSA_PSK_WITH_NULL_SHA256", "TLSv1", "RSAPSK", "RSA", "None", "SHA256", 0 },
    { 0x00b5, "DHE-PSK-NULL-SHA384", "TLS_DHE_PSK_WITH_NULL_SHA384", "TLSv1", "DHEPSK", "PSK", "None", "SHA384", 0 },
    { 0x00b4, "DHE-PSK-NULL-SHA256", "TLS_DHE_PSK_WITH_NULL_SHA256", "TLSv1", "DHEPSK", "PSK", "None", "SHA256", 0 },
    { 0x002e, "RSA-PSK-NULL-SHA", "TLS_RSA_PSK_WITH_NULL_SHA", "SSLv3", "RSAPSK", "RSA", "None", "SHA1", 0 },
    { 0x002d, "DHE-PSK-NULL-SHA", "TLS_DHE_PSK_WITH_NULL_SHA", "SSLv3", "DHEPSK", "PSK", "None", "SHA1", 0 },
    { 0x0002, "NULL-SHA", "TLS_RSA_WITH_NULL_SHA", "SSLv3", "RSA", "RSA", "None", "SHA1", 0 },
    { 0x0001, "NULL-MD5", "TLS_RSA_WITH_NULL_MD5", "SSLv3", "RSA", "RSA", "None", "MD5", 0 },
    { 0x00b1, "PSK-NULL-SHA384", "TLS_PSK_WITH_NULL_SHA384", "TLSv1", "PSK", "PSK", "None", "SHA384", 0 },
    { 0x00b0, "PSK-NULL-SHA256", "TLS_PSK_WITH_NULL_SHA256", "TLSv1", "PSK", "PSK", "None", "SHA256", 0 },
    { 0x002c, "PSK-NULL-SHA", "TLS_PSK_WITH_NULL_SHA", "SSLv3", "PSK", "PSK", "None", "SHA1", 0 },
};

enum { OG_N = sizeof og_suites / sizeof *og_suites, OG_FIRST = 5, OG_USUAL = 3 };   /* the first are for TLS 1.3, not all of them usual */

struct og_list { short at[OG_N]; char on[OG_N]; int n, level; };

static int
og_bits (const struct og_suite *s)
{
    return strstr (s->cipher, "CCM8") ? 64 : strstr (s->cipher, "256") ? 256 : strstr (s->cipher, "128") ? 128 : 0;
}

/* Is S in the class NAME of N letters? -1 when there is no such class. */
static int
og_in_class (const struct og_suite *s, const char *name, size_t n)
{
    /* The field that has to be alike: exchange, signature, cipher, MAC or
       version. Two words stand for both kinds. */
    static const struct { const char *name; char field; const char *a, *b; } classes[] = {
        { "kRSA", 'x', "RSA", NULL }, { "kDHE", 'x', "DH", NULL }, { "kEDH", 'x', "DH", NULL }, { "kECDHE", 'x', "ECDH", NULL },
        { "kEECDH", 'x', "ECDH", NULL }, { "kPSK", 'x', "PSK", NULL }, { "kRSAPSK", 'x', "RSAPSK", NULL },
        { "kDHEPSK", 'x', "DHEPSK", NULL }, { "kECDHEPSK", 'x', "ECDHEPSK", NULL }, { "kSRP", 'x', "SRP", NULL },
        { "SRP", 'x', "SRP", NULL }, { "DH", 'x', "DH", NULL }, { "ECDH", 'x', "ECDH", NULL },
        { "aRSA", 's', "RSA", NULL }, { "aDSS", 's', "DSS", NULL }, { "DSS", 's', "DSS", NULL }, { "aNULL", 's', "None", NULL },
        { "aECDSA", 's', "ECDSA", NULL }, { "ECDSA", 's', "ECDSA", NULL }, { "aPSK", 's', "PSK", NULL }, { "aSRP", 's', "SRP", NULL },
        { "eNULL", 'c', "None", NULL }, { "NULL", 'c', "None", NULL }, { "AES128", 'c', "AES~(128)", NULL }, { "AES256", 'c', "AES~(256)", NULL },
        { "AES", 'c', "AES~", NULL }, { "AESGCM", 'c', "AESGCM", NULL }, { "AESCCM", 'c', "AESCCM", NULL }, { "AESCCM8", 'c', "AESCCM8", NULL },
        { "CHACHA20", 'c', "CHACHA20", NULL }, { "CAMELLIA", 'c', "Camellia", NULL }, { "CAMELLIA128", 'c', "Camellia(128)", NULL },
        { "CAMELLIA256", 'c', "Camellia(256)", NULL }, { "ARIA", 'c', "ARIAGCM", NULL }, { "ARIAGCM", 'c', "ARIAGCM", NULL },
        { "ARIA128", 'c', "ARIAGCM(128)", NULL }, { "ARIA256", 'c', "ARIAGCM(256)", NULL }, { "CBC", 'c', "AES(", "Camellia" },
        { "MD5", 'm', "MD5", NULL }, { "SHA1", 'm', "SHA1", NULL }, { "SHA", 'm', "SHA1", NULL }, { "SHA256", 'm', "SHA256", NULL },
        { "SHA384", 'm', "SHA384", NULL }, { "SSLv3", 'v', "SSLv3", NULL }, { "TLSv1", 'v', "TLSv1", NULL }, { "TLSv1.0", 'v', "TLSv1", NULL },
        { "TLSv1.2", 'v', "TLSv1.2", NULL }
    };
#define OG_IS(TEXT) (n == sizeof TEXT - 1 && !memcmp (name, TEXT, n))
    int null = !strcmp (s->cipher, "None"), nobody = !strcmp (s->sign, "None"), weak = strstr (s->cipher, "CCM8") != NULL;
    if (OG_IS ("ALL"))
        return !null;
    if (OG_IS ("COMPLEMENTOFALL"))
        return null;
    if (OG_IS ("COMPLEMENTOFDEFAULT"))
        return s->off;
    if (OG_IS ("HIGH"))
        return !null && !weak;
    if (OG_IS ("MEDIUM"))
        return weak;
    if (OG_IS ("FIPS"))
        return (!strncmp (s->cipher, "AES(", 4) || !strncmp (s->cipher, "AESGCM", 6)) && strcmp (s->exchange, "SRP");
    if (OG_IS ("RSA"))
        return !strcmp (s->exchange, "RSA");
    if (OG_IS ("DHE") || OG_IS ("EDH"))
        return !strcmp (s->exchange, "DH") && !nobody;
    if (OG_IS ("ECDHE") || OG_IS ("EECDH"))
        return !strcmp (s->exchange, "ECDH") && !nobody;
    if (OG_IS ("ADH"))
        return !strcmp (s->exchange, "DH") && nobody;
    if (OG_IS ("AECDH"))
        return !strcmp (s->exchange, "ECDH") && nobody;
    if (OG_IS ("PSK"))
        return strstr (s->exchange, "PSK") != NULL;
    for (size_t i = 0; i < sizeof classes / sizeof *classes; i++) {
        if (strlen (classes[i].name) != n || memcmp (classes[i].name, name, n))
            continue;
        const char *a = classes[i].a;
        switch (classes[i].field) {
        case 'x': return !strcmp (s->exchange, a);
        case 's': return !strcmp (s->sign, a);
        case 'm': return !strcmp (s->mac, a);
        case 'v': return !strcmp (s->version, a);
        default: break;
        }
        if (!strncmp (a, "AES~", 4))    /* in any mode */
            return !strncmp (s->cipher, "AES", 3) && (!a[4] || strstr (s->cipher, a + 4));
        size_t length = strlen (a);
        if (!strncmp (s->cipher, a, length))
            return 1;
        return classes[i].b && !strncmp (s->cipher, classes[i].b, strlen (classes[i].b));
    }
    if (strlen (s->name) == n && !memcmp (s->name, name, n))
        return 1;
    for (int i = OG_FIRST; i < OG_N; i++)
        if (strlen (og_suites[i].name) == n && !memcmp (og_suites[i].name, name, n))
            return 0;
    return -1;
#undef OG_IS
}

/* Is S in all the classes of TEXT, which are joined by plus signs? */
static int
og_matches (const struct og_suite *s, const char *text, size_t n)
{
    int all = 1;
    for (size_t i = 0; i <= n;) {
        size_t m = 0;
        while (i + m < n && text[i + m] != '+')
            m++;
        int is = og_in_class (s, text + i, m);
        if (is < 0)
            return -1;
        all &= is;
        i += m + 1;
    }
    return all;
}

/* Move the entry AT to the end, or to the start. */
static void
og_move (struct og_list *l, int at, int to_end, int on)
{
    short x = l->at[at];
    if (to_end) {
        memmove (l->at + at, l->at + at + 1, (l->n - at - 1) * sizeof *l->at);
        memmove (l->on + at, l->on + at + 1, l->n - at - 1);
        at = l->n - 1;
    } else {
        memmove (l->at + 1, l->at, at * sizeof *l->at);
        memmove (l->on + 1, l->on, at);
        at = 0;
    }
    l->at[at] = x;
    l->on[at] = on;
}

/* Apply one word: add what is not there, or with a sign put it last, take it
   out, or take it out for ever. BITS above -1 chooses by strength instead. */
static void
og_apply (struct og_list *l, char sign, const char *text, size_t n, int bits)
{
    int count = l->n;
    if (bits < 0 && og_matches (&og_suites[OG_FIRST], text, n) < 0)
        return;                         /* words that are not known count for nothing */
    if (sign == '-') {
        for (int i = count - 1, seen = 0; seen < count; seen++)
            if (l->on[i] && og_matches (&og_suites[l->at[i]], text, n))
                og_move (l, i, 0, 0);
            else
                i--;
        return;
    }
    if (sign == '!') {
        int to = 0;
        for (int i = 0; i < count; i++)
            if (!og_matches (&og_suites[l->at[i]], text, n)) {
                l->at[to] = l->at[i];
                l->on[to++] = l->on[i];
            }
        l->n = to;
        return;
    }
    for (int i = 0, seen = 0; seen < count; seen++) {
        const struct og_suite *s = &og_suites[l->at[i]];
        int is = bits >= 0 ? og_bits (s) == bits : og_matches (s, text, n);
        if (is && l->on[i] == (sign == '+'))
            og_move (l, i, 1, 1);
        else
            i++;
    }
}

static int
og_rules (struct og_list *l, const char *text)
{
    static const char ends[] = ": ;,";
    int good = 1;
    while (*text) {
        if (strchr (ends, *text)) {
            text++;
            continue;
        }
        char sign = strchr ("+-!@", *text) ? *text++ : 0;
        size_t n = strspn (text, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.=+_");
        if (!n)
            return 0;
        if (sign != '@')
            og_apply (l, sign, text, n, -1);
        else if (n == 8 && !strncmp (text, "STRENGTH", 8)) {
            static const int bits[] = { 256, 128, 64, 0 };
            for (int i = 0; i < 4; i++)
                og_apply (l, '+', NULL, 0, bits[i]);
        } else if (n == 10 && !strncmp (text, "SECLEVEL=", 9) && text[9] >= '0' && text[9] <= '5')
            l->level = text[9] - '0';
        else
            good = 0;
        text += n;
    }
    return good;
}

/* Fill L from TEXT. 0 when nothing is left. */
static int
og_choose (struct og_list *l, const char *text)
{
    memset (l, 0, sizeof *l);
    l->level = 2;
    for (int i = OG_FIRST; i < OG_N; i++)
        l->at[l->n++] = i;
    if (!strncmp (text, "SUITEB", 6)) {
        /* What comes after such a word does not count. */
        int one = !strncmp (text + 6, "128ONLY", 7), two = !strncmp (text + 6, "192", 3) || !strncmp (text + 6, "128C2", 5);
        if (one || two || !strncmp (text + 6, "128", 3))
            text = one ? "ECDHE-ECDSA-AES128-GCM-SHA256" : two ? "ECDHE-ECDSA-AES256-GCM-SHA384"
                                                                : "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384";
    }
    if (!strncmp (text, "DEFAULT", 7)) {
        og_rules (l, "ALL:!COMPLEMENTOFDEFAULT:!eNULL");
        text += 7;
    }
    if (!og_rules (l, text))
        return 0;
    for (int i = 0; i < l->n; i++)
        if (l->on[i])
            return 1;
    return 0;
}

enum { OG_S = 10, OG_V, OG_VV, OG_STDNAME, OG_CONVERT, OG_TLS10, OG_TLS11, OG_TLS12, OG_TLS13, OG_PSK, OG_SRP, OG_SUITES };

static const struct os_option og_options[] = {
    { "v", OG_V, 0, "Show the parts of each suite" }, { "V", OG_VV, 0, "The same, with its number" },
    { "stdname", OG_STDNAME, 0, "The same, with the name in the standards" },
    { "convert", OG_CONVERT, 's', "Show the name here for one in the standards" },
    { "s", OG_S, 0, "Only suites that a connection could use" }, { "tls1", OG_TLS10, 0, "With -s: for TLS 1.0" },
    { "tls1_1", OG_TLS11, 0, "With -s: for TLS 1.1" }, { "tls1_2", OG_TLS12, 0, "With -s: for TLS 1.2" },
    { "tls1_3", OG_TLS13, 0, "With -s: for TLS 1.3" }, { "psk", OG_PSK, 0, "With -s: also those with a shared key" },
    { "srp", OG_SRP, 0, "With -s: also those with SRP" }, { "ciphersuites", OG_SUITES, 's', "The suites for TLS 1.3" }, { NULL, 0, 0, NULL }
};

/* Could a connection of VERSION, or any for 0, use the suite? */
static int
og_usable (const struct og_suite *s, int version, int level, int psk, int srp)
{
    static const int least[] = { 0, 80, 112, 128, 192, 256 };
    int is_13 = !strcmp (s->version, "TLSv1.3"), bits = og_bits (s);
    if (is_13 ? version && version != 13 : version == 13)
        return 0;
    if (version && version < 12 && (level > 0 || !strcmp (s->version, "TLSv1.2")))
        return 0;
    if (!psk && strstr (s->exchange, "PSK"))
        return 0;
    if (!srp && !strcmp (s->exchange, "SRP"))
        return 0;
    if (!level)
        return 1;
    if (bits < least[level] || !strcmp (s->sign, "None") || !strcmp (s->mac, "MD5") || (level > 3 && !strcmp (s->mac, "SHA1")))
        return 0;
    return level < 3 || is_13 || !strcmp (s->exchange, "DH") || !strcmp (s->exchange, "ECDH") || !strcmp (s->exchange, "DHEPSK") ||
           !strcmp (s->exchange, "ECDHEPSK");
}

static int
os_ciphers (void)
{
    int option, details = 0, numbers = 0, standard = 0, usable = 0, version = 0, psk = 0, srp = 0, n13 = OG_USUAL, shown = 0;
    int suites[OG_FIRST] = { 0, 1, 2 };
    const char *convert = NULL, *given = NULL, *text = "DEFAULT";
    struct og_list l;
    while ((option = os_next (og_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (og_options, "[list]", "Show the cipher suites that a list stands for.");
        case OG_S: usable = 1; break;
        case OG_V: details = 1; break;
        case OG_VV: details = numbers = 1; break;
        case OG_STDNAME: details = standard = 1; break;
        case OG_CONVERT: convert = os_opt.arg; break;
        case OG_TLS10: version = 10; break;
        case OG_TLS11: version = 11; break;
        case OG_TLS12: version = 12; break;
        case OG_TLS13: version = 13; break;
        case OG_PSK: psk = 1; break;
        case OG_SRP: srp = 1; break;
        case OG_SUITES: given = os_opt.arg; break;
        default: break;
        }
    if (os_opt.argc - os_opt.at == 1)
        text = os_opt.argv[os_opt.at++];
    if (os_no_extra ())
        return 1;
    os_out = stdout;
    if (convert) {
        int i = 0;
        while (i < OG_N && strcmp (og_suites[i].standard, convert))
            i++;
        printf ("OpenSSL cipher name: %s\n", i < OG_N ? og_suites[i].name : "(NONE)");
        return 0;
    }
    if (given) {
        n13 = 0;
        for (const char *p = given; *p;) {
            size_t n = strcspn (p, ":");
            int i = 0;
            while (i < OG_FIRST && (strlen (og_suites[i].name) != n || memcmp (og_suites[i].name, p, n)))
                i++;
            for (int j = 0; j < n13; j++)
                if (suites[j] == i)
                    i = OG_FIRST + 1;
            if (i < OG_FIRST)
                suites[n13++] = i;
            p += n;
            if (*p)
                p++;
        }
        if (*given && !n13) {
            fputs ("Error setting TLSv1.3 ciphersuites\n", stderr);
            return 1;
        }
    }
    if (!og_choose (&l, text)) {
        fputs ("Error in cipher list\n", stderr);
        return 1;
    }
    for (int i = 0; i < n13 + l.n; i++) {
        if (i >= n13 && !l.on[i - n13])
            continue;
        const struct og_suite *s = &og_suites[i < n13 ? suites[i] : l.at[i - n13]];
        if (usable && !og_usable (s, version, l.level, psk, srp))
            continue;
        if (!details) {
            printf ("%s%s", shown++ ? ":" : "", s->name);
            continue;
        }
        if (numbers)
            printf ("          0x%02X,0x%02X - ", s->number >> 8, s->number & 255);
        if (standard)
            printf ("%-45s - ", s->standard);
        printf ("%-30s %-7s Kx=%-8s Au=%-5s Enc=%-22s Mac=%-4s\n", s->name, s->version, s->exchange, s->sign, s->cipher, s->mac);
    }
    if (!details)
        putchar ('\n');
    return 0;
}

#endif
