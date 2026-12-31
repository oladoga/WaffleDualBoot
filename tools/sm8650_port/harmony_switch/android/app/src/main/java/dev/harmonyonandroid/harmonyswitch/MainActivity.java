// SPDX-License-Identifier: Apache-2.0
package dev.harmonyonandroid.harmonyswitch;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {

    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private SwitchController controller;

    private TextView statusValue;
    private TextView pendingValue;
    private TextView helperValue;
    private Button btnHarmony;
    private Button btnMenu;
    private Button btnClear;
    private Button btnRefresh;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        controller = new SwitchController(this);

        statusValue = findViewById(R.id.tv_status_value);
        pendingValue = findViewById(R.id.tv_pending_value);
        helperValue = findViewById(R.id.tv_helper_value);
        btnHarmony = findViewById(R.id.btn_switch_harmony);
        btnMenu = findViewById(R.id.btn_switch_menu);
        btnClear = findViewById(R.id.btn_clear_pending);
        btnRefresh = findViewById(R.id.btn_refresh);

        btnHarmony.setOnClickListener(v -> confirmAndSwitch(
            OneShotToken.Target.HARMONY,
            getString(R.string.confirm_harmony_title),
            getString(R.string.confirm_harmony_body)
        ));
        btnMenu.setOnClickListener(v -> confirmAndSwitch(
            OneShotToken.Target.MENU,
            getString(R.string.confirm_menu_title),
            getString(R.string.confirm_menu_body)
        ));
        btnClear.setOnClickListener(v -> {
            setBusy(true);
            io.execute(() -> {
                SwitchController.ActionResult res = controller.clearPending();
                runOnUiThread(() -> {
                    Toast.makeText(this, res.message, Toast.LENGTH_SHORT).show();
                    refreshStatus();
                });
            });
        });
        btnRefresh.setOnClickListener(v -> refreshStatus());
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        io.shutdownNow();
    }

    private void setBusy(boolean busy) {
        btnHarmony.setEnabled(!busy);
        btnMenu.setEnabled(!busy);
        btnClear.setEnabled(!busy);
        btnRefresh.setEnabled(!busy);
    }

    private void refreshStatus() {
        setBusy(true);
        String bin = controller.resolveBinaryPath();
        helperValue.setText(bin != null ? bin : "未安装 (请安装内置 libhb_switch.so 的 APK 或推送 /data/local/tmp/hb_switch)");
        io.execute(() -> {
            SwitchController.Status st = controller.queryStatus();
            runOnUiThread(() -> {
                setBusy(false);
                if (!st.ok) {
                    statusValue.setText("Android 16 · hmos_data 未就绪\n" + (st.errorMessage != null ? st.errorMessage : ""));
                    pendingValue.setText("未知");
                    btnClear.setVisibility(View.GONE);
                } else {
                    statusValue.setText(st.hmosDataAvailable
                        ? "Android 16 · hmos_data 已就绪 (Enforcing)"
                        : "Android 16 · 未检测到 hmos_data");
                    String pText;
                    if (st.pendingTarget == OneShotToken.Target.HARMONY) {
                        pText = "下次重启进入 HarmonyOS 7 (" + st.origin + ")";
                    } else if (st.pendingTarget == OneShotToken.Target.ANDROID) {
                        pText = "下次重启进入 Android 16 (" + st.origin + ")";
                    } else if (st.pendingTarget == OneShotToken.Target.MENU) {
                        pText = "下次重启进入 HarmonyBoot 菜单 (" + st.origin + ")";
                    } else {
                        pText = "无待切换任务（默认 5 秒进入 Android 16）";
                    }
                    pendingValue.setText(pText);
                    btnClear.setVisibility(st.pendingTarget != null ? View.VISIBLE : View.GONE);
                }
            });
        });
    }

    private void confirmAndSwitch(OneShotToken.Target target, String title, String message) {
        new AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.action_reboot_now, (d, which) -> {
                setBusy(true);
                io.execute(() -> {
                    SwitchController.ActionResult res = controller.armAndSwitch(target, "android", true);
                    runOnUiThread(() -> {
                        setBusy(false);
                        if (!res.ok) {
                            Toast.makeText(this, res.message, Toast.LENGTH_LONG).show();
                        }
                        refreshStatus();
                    });
                });
            })
            .show();
    }
}
