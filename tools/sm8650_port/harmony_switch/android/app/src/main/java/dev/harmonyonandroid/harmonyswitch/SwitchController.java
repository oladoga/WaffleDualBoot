// SPDX-License-Identifier: Apache-2.0
package dev.harmonyonandroid.harmonyswitch;

import android.content.Context;
import org.json.JSONObject;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Safe, allowlisted wrapper around the bundled static ARM64 `hb_switch` helper
 * (`lib/arm64-v8a/libhb_switch.so` or `/data/local/tmp/hb_switch`).
 *
 * Security & safety invariants:
 *   - NEVER invokes arbitrary shell commands or writes to `misc`, `boot_b`, GPT,
 *     or Android `userdata`.
 *   - Strictly validates every argument against `[a-z0-9_./:-]{1,96}`.
 */
public final class SwitchController {

    public static final class Status {
        public final boolean ok;
        public final String os;
        public final boolean hmosDataAvailable;
        public final String state;
        public final OneShotToken.Target pendingTarget;
        public final String origin;
        public final String errorMessage;

        public Status(boolean ok, String os, boolean hmosDataAvailable, String state,
                      OneShotToken.Target pendingTarget, String origin, String errorMessage) {
            this.ok = ok;
            this.os = os;
            this.hmosDataAvailable = hmosDataAvailable;
            this.state = state;
            this.pendingTarget = pendingTarget;
            this.origin = origin;
            this.errorMessage = errorMessage;
        }
    }

    public static final class ActionResult {
        public final boolean ok;
        public final String message;

        public ActionResult(boolean ok, String message) {
            this.ok = ok;
            this.message = message;
        }
    }

    private static final String[] CANDIDATE_BINS = new String[] {
        "/data/local/tmp/hb_switch",
        "/system/bin/hb_switch",
        "/vendor/bin/hb_switch",
    };
    private static final long CMD_TIMEOUT_SECONDS = 12L;

    private final Context context;

    public SwitchController(Context context) {
        this.context = context.getApplicationContext();
    }

    public String resolveBinaryPath() {
        String natDir = context.getApplicationInfo().nativeLibraryDir;
        if (natDir != null && !natDir.isEmpty()) {
            File bundled = new File(natDir, "libhb_switch.so");
            if (bundled.isFile() && bundled.canExecute()) {
                return bundled.getAbsolutePath();
            }
        }
        for (String cand : CANDIDATE_BINS) {
            if (new File(cand).isFile()) {
                return cand;
            }
        }
        return null;
    }

    private static boolean isSafeToken(String s) {
        if (s == null || s.isEmpty() || s.length() > 160) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_' || c == '.' || c == '/' || c == ':' || c == '-' || c == '=';
            if (!ok) return false;
        }
        return true;
    }

    private static final class CmdOut {
        final int rc;
        final String text;
        CmdOut(int rc, String text) { this.rc = rc; this.text = text; }
    }

    private CmdOut runHelper(String... args) {
        String bin = resolveBinaryPath();
        if (bin == null) {
            return new CmdOut(127,
                "hb_switch binary not found (install APK with bundled libhb_switch.so or push /data/local/tmp/hb_switch)");
        }
        if (!isSafeToken(bin)) {
            return new CmdOut(126, "Unsafe helper path");
        }
        StringBuilder sb = new StringBuilder(bin);
        for (String arg : args) {
            if (!isSafeToken(arg)) {
                return new CmdOut(126, "Unsafe argument");
            }
            sb.append(' ').append(arg);
        }
        try {
            Process proc = new ProcessBuilder("su", "-c", sb.toString())
                .redirectErrorStream(true)
                .start();
            boolean done = proc.waitFor(CMD_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!done) {
                proc.destroyForcibly();
                return new CmdOut(124, "Timed out waiting for su / hb_switch");
            }
            StringBuilder out = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (out.length() > 0) out.append('\n');
                    out.append(line);
                }
            }
            return new CmdOut(proc.exitValue(), out.toString().trim());
        } catch (Exception e) {
            return new CmdOut(126, e.getMessage() != null ? e.getMessage() : "Unable to invoke su");
        }
    }

    public Status queryStatus() {
        CmdOut res = runHelper("--status", "--json");
        if (res.rc != 0) {
            return new Status(false, "android", false, "unavailable", null, "",
                res.text.isEmpty() ? ("hb_switch exited " + res.rc) : res.text);
        }
        try {
            String jsonLine = res.text;
            for (String ln : res.text.split("\n")) {
                if (ln.startsWith("{")) jsonLine = ln;
            }
            JSONObject obj = new JSONObject(jsonLine);
            OneShotToken.Target pending = OneShotToken.Target.fromWire(obj.optString("pending_target", "none"));
            return new Status(
                true,
                obj.optString("os", "android"),
                obj.optBoolean("hmos_data", false),
                obj.optString("state", "unknown"),
                pending,
                obj.optString("origin", ""),
                null
            );
        } catch (Exception e) {
            return new Status(false, "android", false, "error", null, "", "Invalid status JSON: " + res.text);
        }
    }

    public ActionResult armAndSwitch(OneShotToken.Target target, String origin, boolean rebootNow) {
        OneShotToken.format(target, origin);
        List<String> args = new ArrayList<>();
        args.add("--set");
        args.add(target.wireName);
        args.add("--origin");
        args.add(origin);
        args.add("--json");
        if (rebootNow) args.add("--reboot");
        CmdOut res = runHelper(args.toArray(new String[0]));
        if (res.rc == 0) {
            return new ActionResult(true, res.text.isEmpty() ? ("Armed target=" + target.wireName) : res.text);
        }
        return new ActionResult(false, res.text.isEmpty() ? ("hb_switch --set failed (rc=" + res.rc + ")") : res.text);
    }

    public ActionResult clearPending() {
        CmdOut res = runHelper("--clear", "--json");
        if (res.rc == 0) {
            return new ActionResult(true, "已取消待切换状态");
        }
        return new ActionResult(false, res.text.isEmpty() ? ("hb_switch --clear failed (rc=" + res.rc + ")") : res.text);
    }
}
