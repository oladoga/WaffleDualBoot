/* SPDX-License-Identifier: Apache-2.0
 *
 * Small streaming SHA-256 used by the T10/R07 smoke payload binding.
 * The same implementation is compiled into the ARM64 launcher and into the
 * host-side native guard test, so the hash check is exercised off-device.
 */

#ifndef HOA_SHA256_H
#define HOA_SHA256_H

#include <stddef.h>
#include <stdint.h>

struct hoa_sha256_ctx {
	uint32_t state[8];
	uint64_t bits;
	unsigned char block[64];
	size_t used;
};

void hoa_sha256_init(struct hoa_sha256_ctx *ctx);
void hoa_sha256_update(struct hoa_sha256_ctx *ctx, const void *data, size_t len);
void hoa_sha256_final(struct hoa_sha256_ctx *ctx, unsigned char out[32]);

/* One-shot convenience wrappers. */
void hoa_sha256(const void *data, size_t len, unsigned char out[32]);
void hoa_sha256_hex(const unsigned char digest[32], char out[65]);

/* Strict 64-character hexadecimal parser (lower or upper case). */
int hoa_sha256_parse_hex(const char *hex, unsigned char out[32]);

#endif
