/* SPDX-License-Identifier: Apache-2.0
 *
 * FIPS 180-4 SHA-256, written for the launcher's payload binding.  No libc
 * extension or platform-specific crypto library is required.
 */

#include "sha256.h"

#include <string.h>

#define HOA_ROTR32(value, amount)                                              \
	(((value) >> (amount)) | ((value) << (32u - (amount))))

static const uint32_t HOA_SHA256_K[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
	0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
	0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
	0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
	0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
	0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
	0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
	0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
	0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
	0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t load_be32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(unsigned char *p, uint32_t value)
{
	p[0] = (unsigned char)(value >> 24);
	p[1] = (unsigned char)(value >> 16);
	p[2] = (unsigned char)(value >> 8);
	p[3] = (unsigned char)value;
}

static void store_be64(unsigned char *p, uint64_t value)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		p[i] = (unsigned char)(value >> (56u - 8u * i));
}

static void transform(struct hoa_sha256_ctx *ctx, const unsigned char block[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = load_be32(block + 4u * i);
	for (i = 16; i < 64; i++) {
		uint32_t s0 = HOA_ROTR32(w[i - 15], 7) ^
			      HOA_ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = HOA_ROTR32(w[i - 2], 17) ^
			      HOA_ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = HOA_ROTR32(e, 6) ^ HOA_ROTR32(e, 11) ^
			      HOA_ROTR32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t temp1 = h + s1 + ch + HOA_SHA256_K[i] + w[i];
		uint32_t s0 = HOA_ROTR32(a, 2) ^ HOA_ROTR32(a, 13) ^
			      HOA_ROTR32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void hoa_sha256_init(struct hoa_sha256_ctx *ctx)
{
	if (ctx == NULL)
		return;
	ctx->state[0] = 0x6a09e667u;
	ctx->state[1] = 0xbb67ae85u;
	ctx->state[2] = 0x3c6ef372u;
	ctx->state[3] = 0xa54ff53au;
	ctx->state[4] = 0x510e527fu;
	ctx->state[5] = 0x9b05688cu;
	ctx->state[6] = 0x1f83d9abu;
	ctx->state[7] = 0x5be0cd19u;
	ctx->bits = 0;
	ctx->used = 0;
}

void hoa_sha256_update(struct hoa_sha256_ctx *ctx, const void *data, size_t len)
{
	const unsigned char *p = data;

	if (ctx == NULL || (data == NULL && len != 0))
		return;
	ctx->bits += (uint64_t)len * 8u;
	while (len != 0) {
		size_t take = 64u - ctx->used;

		if (take > len)
			take = len;
		memcpy(ctx->block + ctx->used, p, take);
		ctx->used += take;
		p += take;
		len -= take;
		if (ctx->used == 64u) {
			transform(ctx, ctx->block);
			ctx->used = 0;
		}
	}
}

void hoa_sha256_final(struct hoa_sha256_ctx *ctx, unsigned char out[32])
{
	uint64_t bits;
	unsigned int i;

	if (ctx == NULL || out == NULL)
		return;
	bits = ctx->bits;
	ctx->block[ctx->used++] = 0x80u;
	if (ctx->used > 56u) {
		memset(ctx->block + ctx->used, 0, 64u - ctx->used);
		transform(ctx, ctx->block);
		ctx->used = 0;
	}
	memset(ctx->block + ctx->used, 0, 56u - ctx->used);
	store_be64(ctx->block + 56, bits);
	transform(ctx, ctx->block);
	for (i = 0; i < 8; i++)
		store_be32(out + 4u * i, ctx->state[i]);
	memset(ctx, 0, sizeof(*ctx));
}

void hoa_sha256(const void *data, size_t len, unsigned char out[32])
{
	struct hoa_sha256_ctx ctx;

	hoa_sha256_init(&ctx);
	hoa_sha256_update(&ctx, data, len);
	hoa_sha256_final(&ctx, out);
}

void hoa_sha256_hex(const unsigned char digest[32], char out[65])
{
	static const char hex[] = "0123456789abcdef";
	unsigned int i;

	if (digest == NULL || out == NULL)
		return;
	for (i = 0; i < 32; i++) {
		out[2u * i] = hex[digest[i] >> 4];
		out[2u * i + 1u] = hex[digest[i] & 0x0fu];
	}
	out[64] = '\0';
}

static int hex_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int hoa_sha256_parse_hex(const char *hex, unsigned char out[32])
{
	unsigned int i;

	if (hex == NULL || out == NULL || strlen(hex) != 64u)
		return -1;
	for (i = 0; i < 32; i++) {
		int hi = hex_value(hex[2u * i]);
		int lo = hex_value(hex[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	return 0;
}
