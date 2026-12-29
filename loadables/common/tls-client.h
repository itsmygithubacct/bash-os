/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_TLS_CLIENT_H
#define BASHOS_TLS_CLIENT_H

#include <unistd.h>
#include "_mbedtls_ssl.h"
#include "_mbedtls_x509_crt.h"

/* Call only after checking any caller-specific CA file. A parse failure
   on the first readable bundle does not trigger a second lookup. */
static inline const char *
bos_tls_system_ca (void)
{
  if (access ("/etc/ssl/cert.pem", R_OK) == 0)
    return "/etc/ssl/cert.pem";
  if (access ("/etc/ssl/certs/ca-certificates.crt", R_OK) == 0)
    return "/etc/ssl/certs/ca-certificates.crt";
  return NULL;
}

/* The caller selects the verification mode and owns both objects. Apply
   any version limits and other client options before mbedtls_ssl_setup. */
static inline int
bos_tls_client_config (mbedtls_ssl_config *conf, mbedtls_x509_crt *ca, int authmode)
{
  int rc = mbedtls_ssl_config_defaults (conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
  if (rc != 0)
    return rc;
  mbedtls_ssl_conf_authmode (conf, authmode);
  mbedtls_ssl_conf_ca_chain (conf, ca, NULL);
  return 0;
}

#endif
