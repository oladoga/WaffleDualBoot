// SPDX-License-Identifier: Apache-2.0
package dev.harmonyonandroid.harmonyswitch;

import android.app.AlertDialog;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.widget.Toast;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Android 16 Quick Settings Tile ("HarmonyOS 7") for one-tap dual-OS switching.
 * Always requires an explicit confirmation dialog before rebooting.
 */
public final class HarmonySwitchTileService extends TileService {

    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    public void onStartListening() {
        super.onStartListening();
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setLabel(getString(R.string.qs_tile_label));
        tile.setState(Tile.STATE_INACTIVE);
        tile.updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        AlertDialog dialog = new AlertDialog.Builder(this)
            .setTitle(R.string.confirm_harmony_title)
            .setMessage(R.string.confirm_harmony_body)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.action_reboot_now, (d, which) -> {
                SwitchController ctl = new SwitchController(getApplicationContext());
                io.execute(() -> {
                    SwitchController.ActionResult res = ctl.armAndSwitch(
                        OneShotToken.Target.HARMONY, "qs_tile", true
                    );
                    if (!res.ok) {
                        getMainExecutor().execute(() ->
                            Toast.makeText(getApplicationContext(), res.message, Toast.LENGTH_LONG).show()
                        );
                    }
                });
            })
            .create();
        showDialog(dialog);
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        io.shutdownNow();
    }
}
