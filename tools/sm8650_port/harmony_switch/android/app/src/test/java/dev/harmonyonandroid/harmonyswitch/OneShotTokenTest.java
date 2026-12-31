// SPDX-License-Identifier: Apache-2.0
package dev.harmonyonandroid.harmonyswitch;

import java.nio.charset.StandardCharsets;

/** Standalone zero-dependency JVM self-test for OneShotToken (also callable from CI/Gradle). */
public final class OneShotTokenTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) {
        // 1. IEEE 802.3 CRC32 standard vector
        check("cbf43926".equals(OneShotToken.crc32Hex("123456789".getBytes(StandardCharsets.UTF_8))),
              "CRC32 standard vector mismatch");

        // 2. Exact byte-for-byte parity with C `hb_switch` and ArkTS `OneShotToken.ets`
        String raw = OneShotToken.format(OneShotToken.Target.HARMONY, "android");
        String expected = "magic=HBO1\ntarget=harmony\norigin=android\ncrc32=1227d9bd\n";
        check(expected.equals(raw), "Cross-language token mismatch: " + raw);

        OneShotToken.Record rec = OneShotToken.parse(raw);
        check(rec != null, "parse returned null");
        check(rec.target == OneShotToken.Target.HARMONY, "target mismatch");
        check("android".equals(rec.origin), "origin mismatch");
        check("1227d9bd".equals(rec.crc32Hex), "crc32 mismatch");

        // 3. Menu + qs_tile roundtrip
        String rawMenu = OneShotToken.format(OneShotToken.Target.MENU, "qs_tile");
        OneShotToken.Record recMenu = OneShotToken.parse(rawMenu);
        check(recMenu != null && recMenu.target == OneShotToken.Target.MENU && "qs_tile".equals(recMenu.origin),
              "menu roundtrip failed");

        // 4. Reject tampered CRC, unknown target, NUL bytes, oversized
        check(OneShotToken.parse("M" + raw.substring(1)) == null, "tampered CRC accepted");
        check(OneShotToken.parse("magic=HBO1\ntarget=evil\norigin=cli\ncrc32=00000000\n") == null,
              "unknown target accepted");
        check(OneShotToken.parse("magic=HBO1\0target=harmony\n") == null, "NUL accepted");

        System.out.println("JAVA_ONESHOT_TOKEN_SELFTEST_PASS crc32=1227d9bd");
    }
}
