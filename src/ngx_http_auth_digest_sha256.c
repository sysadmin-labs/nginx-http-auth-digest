/*
 * Copyright (c) 2026, Jochen Neumeister <joneum@FreeBSD.org>
 *
 * Use of this source code is governed by the BSD 2-Clause license that can
 * be found in the LICENSE file.
 */

#include "ngx_http_auth_digest_sha256.h"

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static const uint32_t ngx_http_auth_digest_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static void ngx_http_auth_digest_sha256_transform(uint32_t state[8],
                                                  const u_char *p) {
  uint32_t w[64], a, b, c, d, e, f, g, h, s0, s1, t1, t2;
  ngx_uint_t i;

  for (i = 0; i < 16; i++) {
    w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
           ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
  }

  for (i = 16; i < 64; i++) {
    s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  a = state[0];
  b = state[1];
  c = state[2];
  d = state[3];
  e = state[4];
  f = state[5];
  g = state[6];
  h = state[7];

  for (i = 0; i < 64; i++) {
    s1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
    t1 = h + s1 + ((e & f) ^ (~e & g)) + ngx_http_auth_digest_sha256_k[i] + w[i];
    s0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
    t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));

    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

void ngx_http_auth_digest_sha256_init(ngx_http_auth_digest_sha256_t *ctx) {
  ctx->state[0] = 0x6a09e667;
  ctx->state[1] = 0xbb67ae85;
  ctx->state[2] = 0x3c6ef372;
  ctx->state[3] = 0xa54ff53a;
  ctx->state[4] = 0x510e527f;
  ctx->state[5] = 0x9b05688c;
  ctx->state[6] = 0x1f83d9ab;
  ctx->state[7] = 0x5be0cd19;
  ctx->bytes = 0;
}

void ngx_http_auth_digest_sha256_update(ngx_http_auth_digest_sha256_t *ctx,
                                        const void *data, size_t len) {
  const u_char *p = data;
  size_t used, room;

  used = (size_t)(ctx->bytes & 63);
  ctx->bytes += len;

  if (used) {
    room = 64 - used;

    if (len < room) {
      ngx_memcpy(&ctx->block[used], p, len);
      return;
    }

    ngx_memcpy(&ctx->block[used], p, room);
    ngx_http_auth_digest_sha256_transform(ctx->state, ctx->block);
    p += room;
    len -= room;
  }

  while (len >= 64) {
    ngx_http_auth_digest_sha256_transform(ctx->state, p);
    p += 64;
    len -= 64;
  }

  if (len) {
    ngx_memcpy(ctx->block, p, len);
  }
}

void ngx_http_auth_digest_sha256_final(
    u_char result[NGX_HTTP_AUTH_DIGEST_SHA256_LEN],
    ngx_http_auth_digest_sha256_t *ctx) {
  size_t used;
  uint64_t bits;
  ngx_uint_t i;

  used = (size_t)(ctx->bytes & 63);
  bits = ctx->bytes << 3;

  ctx->block[used++] = 0x80;

  if (used > 56) {
    ngx_memzero(&ctx->block[used], 64 - used);
    ngx_http_auth_digest_sha256_transform(ctx->state, ctx->block);
    used = 0;
  }

  ngx_memzero(&ctx->block[used], 56 - used);

  for (i = 0; i < 8; i++) {
    ctx->block[63 - i] = (u_char)(bits >> (8 * i));
  }

  ngx_http_auth_digest_sha256_transform(ctx->state, ctx->block);

  for (i = 0; i < 8; i++) {
    result[4 * i] = (u_char)(ctx->state[i] >> 24);
    result[4 * i + 1] = (u_char)(ctx->state[i] >> 16);
    result[4 * i + 2] = (u_char)(ctx->state[i] >> 8);
    result[4 * i + 3] = (u_char)ctx->state[i];
  }

  ngx_memzero(ctx, sizeof(ngx_http_auth_digest_sha256_t));
}
