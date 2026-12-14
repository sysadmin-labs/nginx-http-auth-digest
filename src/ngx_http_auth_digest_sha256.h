/*
 * Copyright (c) 2026, Jochen Neumeister <joneum@FreeBSD.org>
 *
 * Use of this source code is governed by the BSD 2-Clause license that can
 * be found in the LICENSE file.
 */

#ifndef _NGX_HTTP_AUTH_DIGEST_SHA256_H_INCLUDED_
#define _NGX_HTTP_AUTH_DIGEST_SHA256_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

/*
 * SHA-256 (FIPS 180-4) for the SHA-256 digest algorithm of RFC 7616.  nginx
 * carries MD5 in every build but SHA-256 in none, and taking it from OpenSSL
 * would make OpenSSL a requirement of this module; this is short enough to
 * carry instead.
 */

#define NGX_HTTP_AUTH_DIGEST_SHA256_LEN 32

typedef struct {
  uint32_t state[8];
  uint64_t bytes;
  u_char block[64];
} ngx_http_auth_digest_sha256_t;

void ngx_http_auth_digest_sha256_init(ngx_http_auth_digest_sha256_t *ctx);
void ngx_http_auth_digest_sha256_update(ngx_http_auth_digest_sha256_t *ctx,
                                        const void *data, size_t len);
void ngx_http_auth_digest_sha256_final(
    u_char result[NGX_HTTP_AUTH_DIGEST_SHA256_LEN],
    ngx_http_auth_digest_sha256_t *ctx);

#endif
