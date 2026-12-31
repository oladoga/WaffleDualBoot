// SPDX-License-Identifier: Apache-2.0
// Pure ArkTS implementation of the HarmonyBoot `HBO1` one-shot token format,
// byte-for-byte identical to `tools/sm8650_port/harmonyboot/hb_oneshot.h` and
// `OneShotToken.kt` (IEEE 802.3 CRC32 over ASCII LF-terminated body).

export type BootTarget = 'android' | 'harmony' | 'menu';

export interface OneShotRecord {
  target: BootTarget;
  origin: string;
  crc32Hex: string;
}

const MAGIC = 'HBO1';
const MAX_BYTES = 256;
const ORIGIN_PATTERN = /^[a-z0-9_-]{1,24}$/;

export function crc32HexAscii(text: string): string {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < text.length; i++) {
    crc ^= text.charCodeAt(i) & 0xFF;
    for (let b = 0; b < 8; b++) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xEDB88320 & mask);
    }
  }
  const finalVal = (~crc) >>> 0;
  return finalVal.toString(16).padStart(8, '0');
}

export function formatOneShotToken(target: BootTarget, origin: string): string {
  if (!ORIGIN_PATTERN.test(origin)) {
    throw new Error(`Invalid origin tag: ${origin}`);
  }
  const body = `magic=${MAGIC}\ntarget=${target}\norigin=${origin}\n`;
  const crc = crc32HexAscii(body);
  const full = `${body}crc32=${crc}\n`;
  if (full.length > MAX_BYTES) {
    throw new Error(`Token exceeds ${MAX_BYTES} bytes`);
  }
  return full;
}

export function parseOneShotToken(raw: string): OneShotRecord | null {
  if (raw.length === 0 || raw.length > MAX_BYTES || raw.indexOf('\u0000') >= 0) {
    return null;
  }
  const crcIdx = raw.indexOf('\ncrc32=');
  if (crcIdx < 0) {
    return null;
  }
  const body = raw.substring(0, crcIdx + 1);
  const tail = raw.substring(crcIdx + 7);
  if (tail.length !== 9 || tail.charAt(8) !== '\n') {
    return null;
  }
  const hex = tail.substring(0, 8);
  if (!/^[0-9a-f]{8}$/.test(hex)) {
    return null;
  }
  if (crc32HexAscii(body) !== hex) {
    return null;
  }

  const lines = body.substring(0, body.length - 1).split('\n');
  if (lines.length !== 3) {
    return null;
  }
  if (lines[0] !== `magic=${MAGIC}`) {
    return null;
  }
  if (!lines[1].startsWith('target=') || !lines[2].startsWith('origin=')) {
    return null;
  }
  const targetStr = lines[1].substring('target='.length);
  if (targetStr !== 'android' && targetStr !== 'harmony' && targetStr !== 'menu') {
    return null;
  }
  const origin = lines[2].substring('origin='.length);
  if (!ORIGIN_PATTERN.test(origin)) {
    return null;
  }
  return {
    target: targetStr,
    origin: origin,
    crc32Hex: hex,
  };
}
