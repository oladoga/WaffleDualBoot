/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure-C/C++ zero-dependency Baseline DCT YCbCr 4:2:0 JFIF JPEG encoder
 * (ITU-T T.81 / ISO 10918-1) for HarmonyOS 7 Camera STILL_CAPTURE on SM8650.
 *
 * Encodes an NV21 (Y plane + interleaved V,U plane) camera frame with optional
 * scaling directly into a caller-supplied JPEG output buffer (e.g. a HarmonyOS
 * SurfaceBuffer DMA-BUF) using standard Annex K quantization and Huffman tables.
 */
#ifndef HOA_JPEG_ENC_H
#define HOA_JPEG_ENC_H

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    uint32_t bit_buf;
    int bit_cnt;
    bool overflow;
} hoa_jpeg_bw_t;

static inline void hoa_jpeg_emit_byte(hoa_jpeg_bw_t *w, uint8_t b)
{
    if (w->len < w->cap) {
        w->buf[w->len++] = b;
    } else {
        w->overflow = true;
    }
}

static inline void hoa_jpeg_emit_u16(hoa_jpeg_bw_t *w, uint16_t v)
{
    hoa_jpeg_emit_byte(w, (uint8_t)((v >> 8) & 0xFFu));
    hoa_jpeg_emit_byte(w, (uint8_t)(v & 0xFFu));
}

static inline void hoa_jpeg_emit_bits(hoa_jpeg_bw_t *w, uint32_t code, int nbits)
{
    if (nbits <= 0) return;
    w->bit_buf = (w->bit_buf << nbits) | (code & ((1u << nbits) - 1u));
    w->bit_cnt += nbits;
    while (w->bit_cnt >= 8) {
        w->bit_cnt -= 8;
        uint8_t b = (uint8_t)((w->bit_buf >> w->bit_cnt) & 0xFFu);
        hoa_jpeg_emit_byte(w, b);
        if (b == 0xFFu) {
            hoa_jpeg_emit_byte(w, 0x00u); /* ITU-T T.81 byte stuffing */
        }
    }
}

static inline void hoa_jpeg_flush_bits(hoa_jpeg_bw_t *w)
{
    if (w->bit_cnt > 0) {
        int pad = 8 - w->bit_cnt;
        hoa_jpeg_emit_bits(w, (1u << pad) - 1u, pad);
    }
}

typedef struct {
    uint16_t code[256];
    uint8_t len[256];
} hoa_huff_lut_t;

static inline void hoa_jpeg_build_huff_lut(const uint8_t bits[16], const uint8_t *vals,
                                           hoa_huff_lut_t *lut)
{
    memset(lut, 0, sizeof(*lut));
    uint32_t code = 0;
    size_t idx = 0;
    for (int bl = 1; bl <= 16; bl++) {
        for (int i = 0; i < bits[bl - 1]; i++) {
            uint8_t sym = vals[idx++];
            lut->code[sym] = (uint16_t)code;
            lut->len[sym] = (uint8_t)bl;
            code++;
        }
        code <<= 1;
    }
}

static inline void hoa_jpeg_emit_dht(hoa_jpeg_bw_t *w, uint8_t tc_th,
                                     const uint8_t bits[16], const uint8_t *vals,
                                     size_t nvals)
{
    hoa_jpeg_emit_byte(w, 0xFFu);
    hoa_jpeg_emit_byte(w, 0xC4u);
    hoa_jpeg_emit_u16(w, (uint16_t)(2u + 1u + 16u + nvals));
    hoa_jpeg_emit_byte(w, tc_th);
    for (int i = 0; i < 16; i++) hoa_jpeg_emit_byte(w, bits[i]);
    for (size_t i = 0; i < nvals; i++) hoa_jpeg_emit_byte(w, vals[i]);
}

static inline int hoa_jpeg_vli_cat(int val, uint32_t *bits_out)
{
    int abs_v = val < 0 ? -val : val;
    int cat = 0;
    while (abs_v > 0) {
        abs_v >>= 1;
        cat++;
    }
    if (cat == 0) {
        *bits_out = 0;
    } else if (val > 0) {
        *bits_out = (uint32_t)val;
    } else {
        *bits_out = (uint32_t)(val + ((1 << cat) - 1));
    }
    return cat;
}

static inline void hoa_jpeg_fdct_8x8(const float in[64], float out[64], const float cos_t[64])
{
    float tmp[64];
    /* Row 1D DCT */
    for (int r = 0; r < 8; r++) {
        const float *src = in + r * 8;
        float *dst = tmp + r * 8;
        for (int u = 0; u < 8; u++) {
            const float *cu = cos_t + u * 8;
            float s = 0.0f;
            for (int x = 0; x < 8; x++) {
                s += src[x] * cu[x];
            }
            dst[u] = s;
        }
    }
    /* Column 1D DCT */
    for (int u = 0; u < 8; u++) {
        for (int v = 0; v < 8; v++) {
            const float *cv = cos_t + v * 8;
            float s = 0.0f;
            for (int y = 0; y < 8; y++) {
                s += tmp[y * 8 + u] * cv[y];
            }
            out[v * 8 + u] = s;
        }
    }
}

static inline int hoa_jpeg_encode_block(hoa_jpeg_bw_t *w, const float block[64],
                                        const float cos_t[64], const uint8_t qtbl_zz[64],
                                        const hoa_huff_lut_t *dc_lut,
                                        const hoa_huff_lut_t *ac_lut,
                                        int prev_dc)
{
    static const uint8_t kZigZag[64] = {
         0,  1,  8, 16,  9,  2,  3, 10,
        17, 24, 32, 25, 18, 11,  4,  5,
        12, 19, 26, 33, 40, 48, 41, 34,
        27, 20, 13,  6,  7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36,
        29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46,
        53, 60, 61, 54, 47, 55, 62, 63
    };

    float dct[64];
    hoa_jpeg_fdct_8x8(block, dct, cos_t);

    int q[64];
    for (int i = 0; i < 64; i++) {
        float v = dct[kZigZag[i]] / (float)qtbl_zz[i];
        q[i] = (int)(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
    }

    /* DC differential */
    int diff = q[0] - prev_dc;
    uint32_t vbits = 0;
    int cat = hoa_jpeg_vli_cat(diff, &vbits);
    hoa_jpeg_emit_bits(w, dc_lut->code[cat], dc_lut->len[cat]);
    if (cat > 0) hoa_jpeg_emit_bits(w, vbits, cat);

    /* AC run-length */
    int last_nz = 63;
    while (last_nz > 0 && q[last_nz] == 0) last_nz--;
    if (last_nz == 0) {
        hoa_jpeg_emit_bits(w, ac_lut->code[0x00], ac_lut->len[0x00]); /* EOB */
        return q[0];
    }

    int zeros = 0;
    for (int i = 1; i <= last_nz; i++) {
        if (q[i] == 0) {
            zeros++;
            if (zeros == 16) {
                hoa_jpeg_emit_bits(w, ac_lut->code[0xF0], ac_lut->len[0xF0]); /* ZRL */
                zeros = 0;
            }
        } else {
            int ac_cat = hoa_jpeg_vli_cat(q[i], &vbits);
            uint8_t sym = (uint8_t)((zeros << 4) | (ac_cat & 0x0F));
            hoa_jpeg_emit_bits(w, ac_lut->code[sym], ac_lut->len[sym]);
            hoa_jpeg_emit_bits(w, vbits, ac_cat);
            zeros = 0;
        }
    }
    if (last_nz < 63) {
        hoa_jpeg_emit_bits(w, ac_lut->code[0x00], ac_lut->len[0x00]); /* EOB */
    }
    return q[0];
}

/* Encode NV21 (Y + interleaved V,U) with optional source crop rectangle and EXIF Orientation
 * into Baseline JFIF JPEG (4:2:0).
 * Returns encoded byte length (> 0) on success, or 0 on error/overflow. */
static inline size_t hoa_encode_nv21_to_jpeg_ex(const uint8_t *src_nv21,
                                                uint32_t src_w, uint32_t src_h,
                                                uint32_t crop_x, uint32_t crop_y,
                                                uint32_t crop_w, uint32_t crop_h,
                                                uint32_t dst_w, uint32_t dst_h,
                                                int quality, int orientation_deg,
                                                uint8_t *out_buf, size_t out_cap)
{
    if (!src_nv21 || !out_buf || out_cap < 1024 ||
        src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 ||
        dst_w > 16384u || dst_h > 16384u) {
        return 0;
    }
    if (crop_w == 0 || crop_h == 0 || crop_x + crop_w > src_w || crop_y + crop_h > src_h) {
        crop_x = 0; crop_y = 0; crop_w = src_w; crop_h = src_h;
    }
    crop_x &= ~1u;
    crop_y &= ~1u;
    crop_w = (crop_w < 2u) ? 2u : (crop_w & ~1u);
    crop_h = (crop_h < 2u) ? 2u : (crop_h & ~1u);
    if (crop_x + crop_w > src_w) crop_w = src_w - crop_x;
    if (crop_y + crop_h > src_h) crop_h = src_h - crop_y;
    if (quality < 1) quality = 1;
    if (quality > 100) quality = 100;

    /* ITU-T T.81 Annex K.1 standard quantization tables (natural order) */
    static const uint8_t kStdLumQ[64] = {
        16, 11, 10, 16,  24,  40,  51,  61,
        12, 12, 14, 19,  26,  58,  60,  55,
        14, 13, 16, 24,  40,  57,  69,  56,
        14, 17, 22, 29,  51,  87,  80,  62,
        18, 22, 37, 56,  68, 109, 103,  77,
        24, 35, 55, 64,  81, 104, 113,  92,
        49, 64, 78, 87, 103, 121, 120, 101,
        72, 92, 95, 98, 112, 100, 103,  99
    };
    static const uint8_t kStdChromQ[64] = {
        17, 18, 24, 47, 99, 99, 99, 99,
        18, 21, 26, 66, 99, 99, 99, 99,
        24, 26, 56, 99, 99, 99, 99, 99,
        47, 66, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99,
        99, 99, 99, 99, 99, 99, 99, 99
    };
    static const uint8_t kZigZag[64] = {
         0,  1,  8, 16,  9,  2,  3, 10,
        17, 24, 32, 25, 18, 11,  4,  5,
        12, 19, 26, 33, 40, 48, 41, 34,
        27, 20, 13,  6,  7, 14, 21, 28,
        35, 42, 49, 56, 57, 50, 43, 36,
        29, 22, 15, 23, 30, 37, 44, 51,
        58, 59, 52, 45, 38, 31, 39, 46,
        53, 60, 61, 54, 47, 55, 62, 63
    };

    /* ITU-T T.81 Annex K.3 standard Huffman tables */
    static const uint8_t kDcLumBits[16] = { 0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0 };
    static const uint8_t kDcLumVals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };
    static const uint8_t kDcChrBits[16] = { 0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0 };
    static const uint8_t kDcChrVals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };
    static const uint8_t kAcLumBits[16] = { 0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125 };
    static const uint8_t kAcLumVals[162] = {
        0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
        0x22,0x71,0x14,0x32,0x81,0x91,0xA1,0x08,0x23,0x42,0xB1,0xC1,0x15,0x52,0xD1,0xF0,
        0x24,0x33,0x62,0x72,0x82,0x09,0x0A,0x16,0x17,0x18,0x19,0x1A,0x25,0x26,0x27,0x28,
        0x29,0x2A,0x34,0x35,0x36,0x37,0x38,0x39,0x3A,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
        0x4A,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5A,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
        0x6A,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7A,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
        0x8A,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9A,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,
        0xA8,0xA9,0xAA,0xB2,0xB3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xC2,0xC3,0xC4,0xC5,
        0xC6,0xC7,0xC8,0xC9,0xCA,0xD2,0xD3,0xD4,0xD5,0xD6,0xD7,0xD8,0xD9,0xDA,0xE1,0xE2,
        0xE3,0xE4,0xE5,0xE6,0xE7,0xE8,0xE9,0xEA,0xF1,0xF2,0xF3,0xF4,0xF5,0xF6,0xF7,0xF8,
        0xF9,0xFA
    };
    static const uint8_t kAcChrBits[16] = { 0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119 };
    static const uint8_t kAcChrVals[162] = {
        0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
        0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xA1,0xB1,0xC1,0x09,0x23,0x33,0x52,0xF0,
        0x15,0x62,0x72,0xD1,0x0A,0x16,0x24,0x34,0xE1,0x25,0xF1,0x17,0x18,0x19,0x1A,0x26,
        0x27,0x28,0x29,0x2A,0x35,0x36,0x37,0x38,0x39,0x3A,0x43,0x44,0x45,0x46,0x47,0x48,
        0x49,0x4A,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5A,0x63,0x64,0x65,0x66,0x67,0x68,
        0x69,0x6A,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7A,0x82,0x83,0x84,0x85,0x86,0x87,
        0x88,0x89,0x8A,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9A,0xA2,0xA3,0xA4,0xA5,
        0xA6,0xA7,0xA8,0xA9,0xAA,0xB2,0xB3,0xB4,0xB5,0xB6,0xB7,0xB8,0xB9,0xBA,0xC2,0xC3,
        0xC4,0xC5,0xC6,0xC7,0xC8,0xC9,0xCA,0xD2,0xD3,0xD4,0xD5,0xD6,0xD7,0xD8,0xD9,0xDA,
        0xE2,0xE3,0xE4,0xE5,0xE6,0xE7,0xE8,0xE9,0xEA,0xF2,0xF3,0xF4,0xF5,0xF6,0xF7,0xF8,
        0xF9,0xFA
    };

    /* Scale quantization tables in zig-zag order */
    int qscale = (quality < 50) ? (5000 / quality) : (200 - quality * 2);
    uint8_t qy_zz[64], qc_zz[64];
    for (int i = 0; i < 64; i++) {
        int ly = ((int)kStdLumQ[kZigZag[i]] * qscale + 50) / 100;
        int lc = ((int)kStdChromQ[kZigZag[i]] * qscale + 50) / 100;
        if (ly < 1) ly = 1;
        if (ly > 255) ly = 255;
        if (lc < 1) lc = 1;
        if (lc > 255) lc = 255;
        qy_zz[i] = (uint8_t)ly;
        qc_zz[i] = (uint8_t)lc;
    }

    /* Precompute normalized 1D DCT cosine basis: c(u) * 0.5 * cos((2x+1)*u*pi/16) */
    float cos_t[64];
    const float inv_sqrt2 = 0.7071067811865475244f;
    const float pi_16 = 3.14159265358979323846f / 16.0f;
    for (int u = 0; u < 8; u++) {
        float cu = (u == 0) ? (0.5f * inv_sqrt2) : 0.5f;
        for (int x = 0; x < 8; x++) {
            cos_t[u * 8 + x] = cu * cosf((float)(2 * x + 1) * (float)u * pi_16);
        }
    }

    hoa_huff_lut_t dc_lum, ac_lum, dc_chr, ac_chr;
    hoa_jpeg_build_huff_lut(kDcLumBits, kDcLumVals, &dc_lum);
    hoa_jpeg_build_huff_lut(kAcLumBits, kAcLumVals, &ac_lum);
    hoa_jpeg_build_huff_lut(kDcChrBits, kDcChrVals, &dc_chr);
    hoa_jpeg_build_huff_lut(kAcChrBits, kAcChrVals, &ac_chr);

    hoa_jpeg_bw_t w;
    memset(&w, 0, sizeof(w));
    w.buf = out_buf;
    w.cap = out_cap;

    /* 1. SOI + APP0 (JFIF 1.01) */
    hoa_jpeg_emit_u16(&w, 0xFFD8u);
    hoa_jpeg_emit_u16(&w, 0xFFE0u);
    hoa_jpeg_emit_u16(&w, 16u);
    hoa_jpeg_emit_byte(&w, 'J'); hoa_jpeg_emit_byte(&w, 'F');
    hoa_jpeg_emit_byte(&w, 'I'); hoa_jpeg_emit_byte(&w, 'F');
    hoa_jpeg_emit_byte(&w, 0);
    hoa_jpeg_emit_byte(&w, 1); hoa_jpeg_emit_byte(&w, 1); /* v1.01 */
    hoa_jpeg_emit_byte(&w, 0); /* no units */
    hoa_jpeg_emit_u16(&w, 1u); hoa_jpeg_emit_u16(&w, 1u);
    hoa_jpeg_emit_byte(&w, 0); hoa_jpeg_emit_byte(&w, 0);

    /* 1b. Optional APP1 EXIF Orientation tag (0x0112) so portrait photos display upright */
    {
        uint16_t exif_ori = 1u;
        int deg = ((orientation_deg % 360) + 360) % 360;
        if (deg == 90) exif_ori = 6u;
        else if (deg == 180) exif_ori = 3u;
        else if (deg == 270) exif_ori = 8u;
        if (exif_ori != 1u) {
            /* APP1 length = 2 + 6("Exif\0\0") + 8(TIFF hdr) + 2(nEntries=1) + 12(IFD0) + 4(nextIFD=0) = 34 */
            hoa_jpeg_emit_u16(&w, 0xFFE1u);
            hoa_jpeg_emit_u16(&w, 34u);
            hoa_jpeg_emit_byte(&w, 'E'); hoa_jpeg_emit_byte(&w, 'x');
            hoa_jpeg_emit_byte(&w, 'i'); hoa_jpeg_emit_byte(&w, 'f');
            hoa_jpeg_emit_byte(&w, 0);   hoa_jpeg_emit_byte(&w, 0);
            /* Big-endian TIFF header ("MM", 42, IFD0 offset = 8) */
            hoa_jpeg_emit_byte(&w, 'M'); hoa_jpeg_emit_byte(&w, 'M');
            hoa_jpeg_emit_u16(&w, 42u);
            hoa_jpeg_emit_u16(&w, 0u);   hoa_jpeg_emit_u16(&w, 8u);
            /* IFD0: 1 entry -> Tag 0x0112 (Orientation), Type 3 (SHORT), Count 1, Value exif_ori */
            hoa_jpeg_emit_u16(&w, 1u);
            hoa_jpeg_emit_u16(&w, 0x0112u);
            hoa_jpeg_emit_u16(&w, 3u);
            hoa_jpeg_emit_u16(&w, 0u);   hoa_jpeg_emit_u16(&w, 1u);
            hoa_jpeg_emit_u16(&w, exif_ori); hoa_jpeg_emit_u16(&w, 0u);
            /* Next IFD offset = 0 */
            hoa_jpeg_emit_u16(&w, 0u);   hoa_jpeg_emit_u16(&w, 0u);
        }
    }

    /* 2. DQT (table 0 = Y, table 1 = Cb/Cr) */
    hoa_jpeg_emit_u16(&w, 0xFFDBu);
    hoa_jpeg_emit_u16(&w, 2u + 65u + 65u);
    hoa_jpeg_emit_byte(&w, 0x00u);
    for (int i = 0; i < 64; i++) hoa_jpeg_emit_byte(&w, qy_zz[i]);
    hoa_jpeg_emit_byte(&w, 0x01u);
    for (int i = 0; i < 64; i++) hoa_jpeg_emit_byte(&w, qc_zz[i]);

    /* 3. SOF0 (Baseline DCT, 4:2:0) */
    hoa_jpeg_emit_u16(&w, 0xFFC0u);
    hoa_jpeg_emit_u16(&w, 8u + 3u * 3u);
    hoa_jpeg_emit_byte(&w, 8u);
    hoa_jpeg_emit_u16(&w, (uint16_t)dst_h);
    hoa_jpeg_emit_u16(&w, (uint16_t)dst_w);
    hoa_jpeg_emit_byte(&w, 3u);
    hoa_jpeg_emit_byte(&w, 1u); hoa_jpeg_emit_byte(&w, 0x22u); hoa_jpeg_emit_byte(&w, 0u);
    hoa_jpeg_emit_byte(&w, 2u); hoa_jpeg_emit_byte(&w, 0x11u); hoa_jpeg_emit_byte(&w, 1u);
    hoa_jpeg_emit_byte(&w, 3u); hoa_jpeg_emit_byte(&w, 0x11u); hoa_jpeg_emit_byte(&w, 1u);

    /* 4. DHT (4 Annex K tables) */
    hoa_jpeg_emit_dht(&w, 0x00u, kDcLumBits, kDcLumVals, sizeof(kDcLumVals));
    hoa_jpeg_emit_dht(&w, 0x10u, kAcLumBits, kAcLumVals, sizeof(kAcLumVals));
    hoa_jpeg_emit_dht(&w, 0x01u, kDcChrBits, kDcChrVals, sizeof(kDcChrVals));
    hoa_jpeg_emit_dht(&w, 0x11u, kAcChrBits, kAcChrVals, sizeof(kAcChrVals));

    /* 5. SOS */
    hoa_jpeg_emit_u16(&w, 0xFFDAu);
    hoa_jpeg_emit_u16(&w, 6u + 3u * 2u);
    hoa_jpeg_emit_byte(&w, 3u);
    hoa_jpeg_emit_byte(&w, 1u); hoa_jpeg_emit_byte(&w, 0x00u);
    hoa_jpeg_emit_byte(&w, 2u); hoa_jpeg_emit_byte(&w, 0x11u);
    hoa_jpeg_emit_byte(&w, 3u); hoa_jpeg_emit_byte(&w, 0x11u);
    hoa_jpeg_emit_byte(&w, 0u); hoa_jpeg_emit_byte(&w, 63u); hoa_jpeg_emit_byte(&w, 0u);

    /* 6. Encode 16x16 MCUs (4 Y blocks + 1 Cb block + 1 Cr block) with zero-division X LUTs */
    const uint8_t *src_y = src_nv21;
    const uint8_t *src_vu = src_nv21 + (size_t)src_w * src_h;
    const uint32_t src_uv_h = src_h / 2u;
    const uint32_t src_uv_w = src_w / 2u;
    const uint32_t crop_uv_x = crop_x / 2u;
    const uint32_t crop_uv_y = crop_y / 2u;
    const uint32_t crop_uv_w = crop_w / 2u;
    const uint32_t crop_uv_h = crop_h / 2u;

    uint16_t x_lut[16384];
    uint16_t uvx_lut[8192];
    for (uint32_t dx = 0; dx < dst_w; dx++) {
        uint32_t sx = crop_x + (uint32_t)((uint64_t)dx * crop_w / dst_w);
        if (sx >= src_w) sx = src_w - 1u;
        x_lut[dx] = (uint16_t)sx;
    }
    uint32_t dst_uv_w = (dst_w + 1u) / 2u;
    for (uint32_t dx = 0; dx < dst_uv_w; dx++) {
        uint32_t sx = crop_uv_x + (uint32_t)((uint64_t)dx * crop_uv_w / dst_uv_w);
        if (sx >= src_uv_w) sx = src_uv_w - 1u;
        uvx_lut[dx] = (uint16_t)(sx * 2u);
    }

    int prev_y = 0, prev_cb = 0, prev_cr = 0;
    float yb[64], cbb[64], crb[64];

    for (uint32_t mcu_y = 0; mcu_y < dst_h && !w.overflow; mcu_y += 16u) {
        const uint8_t *yrows[16];
        for (uint32_t i = 0; i < 16u; i++) {
            uint32_t dy = mcu_y + i;
            if (dy >= dst_h) dy = dst_h - 1u;
            uint32_t sy = crop_y + (uint32_t)((uint64_t)dy * crop_h / dst_h);
            if (sy >= src_h) sy = src_h - 1u;
            yrows[i] = src_y + (size_t)sy * src_w;
        }
        const uint8_t *vurows[8];
        for (uint32_t py = 0; py < 8u; py++) {
            uint32_t dy = mcu_y + py * 2u;
            if (dy >= dst_h) dy = dst_h - 1u;
            uint32_t sy_uv = crop_uv_y + (uint32_t)((uint64_t)dy * crop_uv_h / dst_h);
            if (sy_uv >= src_uv_h) sy_uv = src_uv_h - 1u;
            vurows[py] = src_vu + (size_t)sy_uv * src_w;
        }

        for (uint32_t mcu_x = 0; mcu_x < dst_w && !w.overflow; mcu_x += 16u) {
            /* Four 8x8 Y blocks in scan order: TL, TR, BL, BR */
            for (uint32_t by = 0; by < 2u; by++) {
                for (uint32_t bx = 0; bx < 2u; bx++) {
                    for (uint32_t py = 0; py < 8u; py++) {
                        const uint8_t *yrow = yrows[by * 8u + py];
                        uint32_t base_x = mcu_x + bx * 8u;
                        for (uint32_t px = 0; px < 8u; px++) {
                            uint32_t dx = base_x + px;
                            if (dx >= dst_w) dx = dst_w - 1u;
                            yb[py * 8u + px] = (float)yrow[x_lut[dx]] - 128.0f;
                        }
                    }
                    prev_y = hoa_jpeg_encode_block(&w, yb, cos_t, qy_zz, &dc_lum, &ac_lum, prev_y);
                }
            }
            /* One 8x8 Cb (U) and one 8x8 Cr (V) block (NV21 order: byte 0 = V/Cr, byte 1 = U/Cb) */
            for (uint32_t py = 0; py < 8u; py++) {
                const uint8_t *vurow = vurows[py];
                for (uint32_t px = 0; px < 8u; px++) {
                    uint32_t dx_uv = (mcu_x / 2u) + px;
                    if (dx_uv >= dst_uv_w) dx_uv = dst_uv_w - 1u;
                    size_t off = uvx_lut[dx_uv];
                    crb[py * 8u + px] = (float)vurow[off + 0u] - 128.0f;
                    cbb[py * 8u + px] = (float)vurow[off + 1u] - 128.0f;
                }
            }
            prev_cb = hoa_jpeg_encode_block(&w, cbb, cos_t, qc_zz, &dc_chr, &ac_chr, prev_cb);
            prev_cr = hoa_jpeg_encode_block(&w, crb, cos_t, qc_zz, &dc_chr, &ac_chr, prev_cr);
        }
    }

    hoa_jpeg_flush_bits(&w);
    hoa_jpeg_emit_u16(&w, 0xFFD9u); /* EOI */
    return w.overflow ? 0u : w.len;
}

static inline size_t hoa_encode_nv21_to_jpeg(const uint8_t *src_nv21,
                                             uint32_t src_w, uint32_t src_h,
                                             uint32_t dst_w, uint32_t dst_h,
                                             int quality,
                                             uint8_t *out_buf, size_t out_cap)
{
    return hoa_encode_nv21_to_jpeg_ex(src_nv21, src_w, src_h,
                                      0u, 0u, src_w, src_h,
                                      dst_w, dst_h, quality, 0, out_buf, out_cap);
}

#ifdef __cplusplus
}
#endif

#endif /* HOA_JPEG_ENC_H */
