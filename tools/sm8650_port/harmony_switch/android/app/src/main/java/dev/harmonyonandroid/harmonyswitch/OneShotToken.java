// SPDX-License-Identifier: Apache-2.0
package dev.harmonyonandroid.harmonyswitch;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.CRC32;

/**
 * Pure Java 17 implementation of the HarmonyBoot `HBO1` one-shot token format,
 * byte-for-byte identical to `tools/sm8650_port/harmonyboot/hb_oneshot.h` and
 * `OneShotToken.ets` (IEEE 802.3 CRC32 over ASCII LF-terminated body).
 */
public final class OneShotToken {
    public static final String MAGIC = "HBO1";
    public static final int MAX_BYTES = 256;

    public enum Target {
        ANDROID("android"),
        HARMONY("harmony"),
        MENU("menu");

        public final String wireName;

        Target(String wireName) {
            this.wireName = wireName;
        }

        public static Target fromWire(String value) {
            if (value == null) return null;
            for (Target t : values()) {
                if (t.wireName.equals(value)) return t;
            }
            return null;
        }
    }

    public static final class Record {
        public final Target target;
        public final String origin;
        public final String crc32Hex;

        public Record(Target target, String origin, String crc32Hex) {
            this.target = target;
            this.origin = origin;
            this.crc32Hex = crc32Hex;
        }
    }

    private OneShotToken() {}

    public static boolean isValidOrigin(String origin) {
        if (origin == null || origin.isEmpty() || origin.length() > 24) return false;
        for (int i = 0; i < origin.length(); i++) {
            char c = origin.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    public static String crc32Hex(byte[] bytes) {
        CRC32 crc = new CRC32();
        crc.update(bytes);
        return String.format(Locale.US, "%08x", crc.getValue() & 0xFFFFFFFFL);
    }

    public static String format(Target target, String origin) {
        if (target == null) throw new IllegalArgumentException("target is null");
        if (!isValidOrigin(origin)) throw new IllegalArgumentException("Invalid origin tag: " + origin);
        String body = "magic=" + MAGIC + "\ntarget=" + target.wireName + "\norigin=" + origin + "\n";
        String hex = crc32Hex(body.getBytes(StandardCharsets.UTF_8));
        String full = body + "crc32=" + hex + "\n";
        if (full.length() > MAX_BYTES) {
            throw new IllegalArgumentException("Token exceeds " + MAX_BYTES + " bytes");
        }
        return full;
    }

    public static Record parse(String raw) {
        if (raw == null || raw.isEmpty() || raw.length() > MAX_BYTES || raw.indexOf('\0') >= 0) {
            return null;
        }
        int crcIdx = raw.indexOf("\ncrc32=");
        if (crcIdx < 0) return null;
        String body = raw.substring(0, crcIdx + 1);
        String tail = raw.substring(crcIdx + 7);
        if (tail.length() != 9 || tail.charAt(8) != '\n') return null;
        String hex = tail.substring(0, 8);
        for (int i = 0; i < 8; i++) {
            char c = hex.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return null;
        }
        if (!crc32Hex(body.getBytes(StandardCharsets.UTF_8)).equals(hex)) return null;

        String trimmed = body.substring(0, body.length() - 1);
        String[] lines = trimmed.split("\n", -1);
        if (lines.length != 3) return null;
        if (!("magic=" + MAGIC).equals(lines[0])) return null;
        if (!lines[1].startsWith("target=") || !lines[2].startsWith("origin=")) return null;

        Target target = Target.fromWire(lines[1].substring("target=".length()));
        if (target == null) return null;
        String origin = lines[2].substring("origin=".length());
        if (!isValidOrigin(origin)) return null;
        return new Record(target, origin, hex);
    }
}
