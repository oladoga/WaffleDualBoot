#!/usr/bin/env python3
"""Idempotent source patcher producing Commercial HarmonyOS 6 (ALN-AL00)
`hybris_display_hmos6.cpp` from Oniro 7.0 `hybris_display.cpp` (SM8650 / waffle).

Applies two live-verified physical OnePlus 12 (SM8650 + QTI Composer3) fixes
that are specific to Commercial HarmonyOS 6's `RSUniRender` and
`libdisplay_composer_service_1.3.z.so` ABI (leaving upstream Oniro 7.0
`hybris_display.cpp` untouched):

  1. Wake-from-sleep black-screen & 560 MiB client-target leak fix:
     - Clears `stickyClientLayers_`, `pendingClientLayers_`, `clientTargetSlots_`,
       and resets all active layers to `COMPOSITION_DEVICE` on
       `SetDisplayPowerStatus(POWER_STATUS_ON)` and `POWER_STATUS_OFF`.
     - Skips `PrepareDisplayLayers` validate and `Commit` present whenever
       `powerStatus_ != POWER_STATUS_ON` so transient off-state validates cannot
       poison `layerId-1` into `stickyClientLayers_`.
     - Never latches single-layer (`layers_.size() <= 1`) `RSUniRender` unified
       output into `stickyClientLayers_` (Commercial `RSUniRender` passes an
       all-zero `0,0,0,0` buffer to `SetDisplayClientBuffer`, so latching
       `layerId-1` into `CLIENT` causes QTI Composer3 to scan out pitch black
       even at backlight 4094).
  2. `composer_host` `+2 sync_file FD/frame` leak fix:
     - Commercial HarmonyOS 6 `libdisplay_composer_service_1.3.z.so` packs
       returned `presentFence` and `releaseFences` via `HdifdParcelable::Init(fd)`
       (which calls `dup(fd)`) and never calls `close(fd)` on the original
       VDI-returned FDs (unlike OpenHarmony 7.0 `DisplayCmdResponser::CloseFenceFd`).
     - Tracks each frame's VDI-returned fence FDs in a file-static per-display
       vector (zero `HybrisDisplay` header/ABI size change) and closes the
       previous frame's returned FDs on the next `Commit()`, `POWER_STATUS_OFF`,
       or `~HybrisDisplay()`, holding `composer_host` steady at ~2 `sync_file`
       FDs (`~27` total FDs) with zero `ERROR_FENCE_COUNT` cache-dump storms.
  3. Dynamic LTPO 60/90/120 Hz `SetDisplayMode` active-mode tracking fix:
     - Updates `activeModeId_ = modeId;` inside `SetDisplayMode()` after
       `setActiveConfigWithConstraints` succeeds so Commercial HGM's dynamic
       60/90/120 Hz switches stay in sync with `SetDisplayPowerStatus(OFF)`'s
       pre-sleep 120 Hz -> 60 Hz cold-wake guard.
  4. Cold-boot single-layer `COMPOSITION_DEVICE` fast-path (`v26`):
     - When `CreateLayer` creates the first layer (`layers_.empty()`), starts
       in `COMPOSITION_DEVICE` without latching `stickyClientLayers_`, matching
       post-wake `RSUniRender` unified scanout from frame 1.
  5. Zero wake/idle black-screen single-layer `CLIENT`/`GPU_TARGET` mirror (`v28`):
     - Calls `getChangedCompositionTypes` BEFORE `hwc2_compat_display_accept_changes`
       per the HWC2 spec.
     - Whenever `layers_.size() == 1` and QTI Composer3/SDM/Iris7 forces the sole
       unified `RSUniRender` layer to `CLIENT` (`GPU_TARGET`, e.g., on 120 Hz
       sleep/wake, `TimingSwitching`, or 70 ms idle timeout), mirrors that sole
       layer's real rendered `ANativeWindowBuffer` + dup'd acquire fence straight
       into `hwc2_compat_display_set_client_target()` (and overrides Commercial
       `RSUniRender`'s empty black `SetDisplayClientBuffer`), then resets the sole
       layer back to `COMPOSITION_DEVICE` after `presentDisplay()`.

Also provides idempotent companion patchers (`v26`/`v27`/`v28`) for:
  - `hybris_layer_hmos6.cpp`: QTI linear NV12 (`0x109`) + `HybrisLayerCloneMirrorBuffer`
    helper exposing the sole layer's latest rendered `ANativeWindowBuffer` & dup'd
    acquire fence to `HybrisDisplay` without changing `HybrisLayer` header ABI.
  - `hooks_hmos6.c`: OnePlus 12 SM8650 AudioReach PAL/ACDB/ODM Bionic path
    redirects (`/odm/etc/`, `/odm/lib64/`, `/vendor/etc/{acdbdata,card-defs,
    usecaseKvManager,Hapticsconfig,microphone_characteristics,mem_logger_config}`,
    `/data/vendor/audio`, `/data/misc/audio`).
  - `hybris_composer_vdi_impl.cpp`: Commercial 16-bit high-precision `0..65535`
    backlight range (`hdr_brightness_config.json`: `min=45` -> `2 nits`,
    `normalMax=57800` -> `600 nits`, `HBM=65535` -> `1200 nits` -> `4094`),
    eliminating both the 255 clamp and the ~30% slider saturation from 10000.
  - `hybris_buffer_vdi_impl.cpp` + `ohos_window_hmos6.cpp`:
    - Maps OHOS `PIXEL_FMT_YCBCR_420_SP` (24, NV12) to QTI SM8650 linear NV12
      (`0x109`, `HAL_PIXEL_FORMAT_YCbCr_420_SP` -> Adreno `QCTPIXELFORMAT_NV12
      = 0x67`, unpadded height matching `GetImageLayout`), with automatic
      `0x102`/`0x23` fallback, eliminating QTI `0x23 -> 0x113 (NV21_ZSL)` Cb/Cr
      blue-face swap.
    - (`v27`) Overrides `ANativeWindow::query` for `NATIVE_WINDOW_BUFFER_AGE`
      (13) in `OhosNativeWindow` with exact AOSP per-buffer frame-number
      tracking (`0` for newly allocated / resized / geometry-changed buffers,
      `nextFrameNumber - lastFrameNumber` for recycled 3/4-buffer slots),
      eliminating Jolla `BaseNativeWindow::_query`'s hardcoded `*value = 2`
      bug that caused `RSUniRender` partial-render retraction ghosting and
      flickering on 3-4 buffer swapchains.
  - `audio_primary_vdi.c`: Exact `CLOCK_MONOTONIC` real-time PCM pacing in
    `rnd_RenderFrame()` / `cap_CaptureFrame()` so AVPlayer/ArkWeb locks to
    exact 1.00x playback speed instead of fast-forwarding.
"""
from __future__ import annotations

import argparse
from pathlib import Path

FENCE_TRACKER_HELPER = """#include "hybris_display.h"
#include <mutex>
#include <unistd.h>

namespace {
/* Commercial HarmonyOS 6 libdisplay_composer_service_1.3.z.so packs returned
 * presentFence and releaseFences via HdifdParcelable::Init(fd) (which dups each
 * FD) and NEVER closes the original VDI-returned FDs. Track each frame's returned
 * FDs per display and close them cleanly on the next Commit(), power-off, or
 * destructor so composer_host never leaks sync_file FDs or hits ERROR_FENCE_COUNT. */
std::mutex g_prevReturnedFenceMtx;
std::unordered_map<uint32_t, std::vector<int32_t>> g_prevReturnedFences;
std::unordered_map<uint32_t, std::vector<int32_t>> g_retiredMirrorFences;
std::unordered_map<uint32_t, bool> g_singleLayerForcedClient;

void ClosePrevReturnedFences(uint32_t devId)
{
    std::lock_guard<std::mutex> lk(g_prevReturnedFenceMtx);
    auto it = g_prevReturnedFences.find(devId);
    if (it != g_prevReturnedFences.end()) {
        for (int32_t fd : it->second) {
            if (fd >= 0) {
                ::close(fd);
            }
        }
        it->second.clear();
    }
}

void CloseRetiredMirrorFences(uint32_t devId)
{
    std::lock_guard<std::mutex> lk(g_prevReturnedFenceMtx);
    auto it = g_retiredMirrorFences.find(devId);
    if (it != g_retiredMirrorFences.end()) {
        for (int32_t fd : it->second) {
            if (fd >= 0) {
                ::close(fd);
            }
        }
        it->second.clear();
    }
}

void TrackRetiredMirrorFence(uint32_t devId, int32_t fd)
{
    if (fd < 0) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_prevReturnedFenceMtx);
    g_retiredMirrorFences[devId].push_back(fd);
}

void TrackReturnedFence(uint32_t devId, int32_t fd)
{
    if (fd < 0) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_prevReturnedFenceMtx);
    g_prevReturnedFences[devId].push_back(fd);
}

std::atomic<int> g_postRestoreHwSkip{0};
} // namespace

namespace OHOS {
namespace HDI {
namespace DISPLAY {
bool HybrisLayerCloneMirrorBuffer(const HybrisLayer* layer,
                                  ANativeWindowBuffer* outBuf,
                                  native_handle_t** outHandleClone,
                                  int32_t* outFenceDup,
                                  int* outPrimaryFd);
} // namespace DISPLAY
} // namespace HDI
} // namespace OHOS"""


def _apply_step(src: str, target: str, replacement: str, marker: str, label: str) -> tuple[str, str]:
    if marker in src:
        return src, f"{label}:already_applied"
    if target not in src:
        raise ValueError(f"Patch anchor not found for {label}")
    return src.replace(target, replacement, 1), f"{label}:applied"


def patch_hybris_display_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Apply all Commercial HarmonyOS 6 wake + fence-leak patches idempotently."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        '#include "hybris_display.h"',
        FENCE_TRACKER_HELPER,
        "ClosePrevReturnedFences",
        "fence_tracker_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    if (pendingFences_) {\n"
        "        hwc2_compat_out_fences_destroy(pendingFences_);\n"
        "        pendingFences_ = nullptr;\n"
        "    }\n"
        "    FreeRetired();",
        "    if (pendingFences_) {\n"
        "        hwc2_compat_out_fences_destroy(pendingFences_);\n"
        "        pendingFences_ = nullptr;\n"
        "    }\n"
        "    FreeRetired();\n"
        "    ClosePrevReturnedFences(devId_);",
        "    FreeRetired();\n    ClosePrevReturnedFences(devId_);",
        "dtor_close_fences",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        '    DISPLAY_CHK_RETURN(err != 0, HDF_FAILURE, DISPLAY_LOGE("setActiveConfigWithConstraints failed"));\n'
        "    swPeriodNs_ = target->vsyncPeriodNs;\n"
        "    return HDF_SUCCESS;",
        '    DISPLAY_CHK_RETURN(err != 0, HDF_FAILURE, DISPLAY_LOGE("setActiveConfigWithConstraints failed"));\n'
        "    activeModeId_ = modeId;\n"
        "    preferredModeId_ = modeId;\n"
        "    swPeriodNs_ = target->vsyncPeriodNs;\n"
        "    return HDF_SUCCESS;",
        '    DISPLAY_CHK_RETURN(err != 0, HDF_FAILURE, DISPLAY_LOGE("setActiveConfigWithConstraints failed"));\n'
        "    activeModeId_ = modeId;\n"
        "    preferredModeId_ = modeId;",
        "set_display_mode_track_active_id",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    if (status == POWER_STATUS_ON) {\n"
        "        framesSinceWake_ = 0;\n"
        "        if (preferredModeId_ != bootModeId_ && activeModeId_ == bootModeId_) {\n"
        "            needModeRestore_ = true;\n"
        "        }\n"
        "    } else if (status == POWER_STATUS_OFF) {\n"
        "        HybrisComposerVdiImpl::WriteBacklight(0);\n"
        "    }",
        "    if (status == POWER_STATUS_ON) {\n"
        "        stickyClientLayers_.clear();\n"
        "        pendingClientLayers_.clear();\n"
        "        needsClientComposition_ = false;\n"
        "        clientTargetSlots_.clear();\n"
        "        nextClientSlot_ = 0;\n"
        "        for (auto& kv : layers_) {\n"
        "            kv.second->SetLayerCompositionType(COMPOSITION_DEVICE);\n"
        "        }\n"
        "        framesSinceWake_ = 0;\n"
        "        if (preferredModeId_ != bootModeId_ && activeModeId_ == bootModeId_) {\n"
        "            needModeRestore_ = true;\n"
        "            /* Keep swPeriodNs_ locked to preferred (120 Hz) cadence while panel\n"
        "             * wakes through 3 safe 60 Hz frames so render_service VSyncSampler\n"
        "             * never phase-locks onto 16.67 ms (60 Hz) during wake. */\n"
        "            for (const auto& m : hwcModes_) {\n"
        "                if (m.id == preferredModeId_ && m.vsyncPeriodNs > 0) {\n"
        "                    swPeriodNs_ = m.vsyncPeriodNs;\n"
        "                    break;\n"
        "                }\n"
        "            }\n"
        "            lastHwVsyncNs_ = 0;\n"
        "            g_postRestoreHwSkip.store(0);\n"
        "        }\n"
        '        DISPLAY_LOGI("SetDisplayPowerStatus(ON): cleared stickyClientLayers & reset %{public}zu layer(s) to DEVICE",\n'
        "            layers_.size());\n"
        "    } else if (status == POWER_STATUS_OFF) {\n"
        "        stickyClientLayers_.clear();\n"
        "        pendingClientLayers_.clear();\n"
        "        needsClientComposition_ = false;\n"
        "        clientTargetSlots_.clear();\n"
        "        nextClientSlot_ = 0;\n"
        "        ClosePrevReturnedFences(devId_);\n"
        "        CloseRetiredMirrorFences(devId_);\n"
        "        g_singleLayerForcedClient[devId_] = false;\n"
        "        HybrisComposerVdiImpl::WriteBacklight(0);\n"
        "    }",
        "Keep swPeriodNs_ locked to preferred (120 Hz) cadence",
        "power_status_clear_sticky_and_fences",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "void HybrisDisplay::OnVsync(int64_t timestampNs)\n"
        "{\n"
        "    lastHwVsyncNs_ = NowNs();\n"
        "    if (vblankCb_) {\n"
        "        vblankCb_(vsyncSeq_++, static_cast<uint64_t>(timestampNs), vblankData_);\n"
        "    }\n"
        "}",
        "void HybrisDisplay::OnVsync(int64_t timestampNs)\n"
        "{\n"
        "    /* Shield render_service VSyncSampler from transient 60 Hz wake-up frames\n"
        "     * and the 2-tick 60->120 Hz switchover gap; SwVsyncLoop supplies steady\n"
        "     * preferred-rate (120 Hz) ticks until hardware 120 Hz stabilizes. */\n"
        "    if (needModeRestore_) {\n"
        "        return;\n"
        "    }\n"
        "    int skip = g_postRestoreHwSkip.load();\n"
        "    if (skip > 0 && g_postRestoreHwSkip.compare_exchange_strong(skip, skip - 1)) {\n"
        "        return;\n"
        "    }\n"
        "    lastHwVsyncNs_ = NowNs();\n"
        "    if (vblankCb_) {\n"
        "        vblankCb_(vsyncSeq_++, static_cast<uint64_t>(timestampNs), vblankData_);\n"
        "    }\n"
        "}",
        "Shield render_service VSyncSampler from transient 60 Hz wake-up frames",
        "on_vsync_shield_60hz_wake",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "        if (framesSinceWake_ >= 3 && preferredModeId_ != bootModeId_) {\n"
        "            needModeRestore_ = false;\n"
        '            DISPLAY_LOGI("Commit: post-wake seamless switch %{public}u -> %{public}u",\n'
        "                activeModeId_, preferredModeId_);\n"
        "            (void)SwitchHwcConfig(preferredModeId_);\n"
        "        }",
        "        if (framesSinceWake_ >= 3 && preferredModeId_ != bootModeId_) {\n"
        '            DISPLAY_LOGI("Commit: post-wake seamless switch %{public}u -> %{public}u",\n'
        "                activeModeId_, preferredModeId_);\n"
        "            (void)SwitchHwcConfig(preferredModeId_);\n"
        "            g_postRestoreHwSkip.store(2);\n"
        "            needModeRestore_ = false;\n"
        "        }",
        "g_postRestoreHwSkip.store(2);",
        "commit_post_wake_skip_transition_ticks",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    for (const auto& kv : stickyClientLayers_) {",
        "    if (powerStatus_ != POWER_STATUS_ON) {\n"
        '        DISPLAY_LOGD("PrepareDisplayLayers devId=%u: display off (%d), skipping validate",\n'
        "            devId_, powerStatus_);\n"
        "        needFlushFb = false;\n"
        "        needsClientComposition_ = false;\n"
        "        pendingClientLayers_.clear();\n"
        "        return HDF_SUCCESS;\n"
        "    }\n"
        "\n"
        "    for (const auto& kv : stickyClientLayers_) {",
        "display off (%d), skipping validate",
        "prepare_skip_while_off",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    /*\n"
        "     * Accept HAL composition changes immediately after validate, before\n"
        "     * returning to render_service.  This keeps the accept call spec-compliant:\n"
        "     * render_service's SetLayerCompositionType calls happen after accept (allowed),\n"
        "     * not between validate and accept (forbidden by HWC2 spec).\n"
        "     */\n"
        "    hwc2_compat_display_accept_changes(display_);\n"
        "\n"
        "    if (numTypes == 0) {",
        "    if (numTypes == 0) {\n"
        "        hwc2_compat_display_accept_changes(display_);\n"
        "        g_singleLayerForcedClient[devId_] = false;",
        "g_singleLayerForcedClient[devId_] = false;\n        if (stickyClientLayers_.empty())",
        "prepare_accept_after_get_changed_types",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "                        bool isNew = (stickyClientLayers_.find(layerId) == stickyClientLayers_.end());\n"
        "                        stickyClientLayers_[layerId] = compInt;\n"
        '                        DISPLAY_LOGW("PrepareDisplayLayers devId=%u: layer %u → "\n'
        '                            "composition %d (%s sticky CLIENT)",\n'
        '                            devId_, layerId, compInt, isNew ? "NEW" : "already");',
        "                        if (layers_.size() <= 1) {\n"
        '                            DISPLAY_LOGW("PrepareDisplayLayers devId=%u: single-layer %u transient comp %d (mirroring to client target)",\n'
        "                                devId_, layerId, compInt);\n"
        "                            g_singleLayerForcedClient[devId_] = true;\n"
        "                        } else {\n"
        "                            bool isNew = (stickyClientLayers_.find(layerId) == stickyClientLayers_.end());\n"
        "                            stickyClientLayers_[layerId] = compInt;\n"
        '                            DISPLAY_LOGW("PrepareDisplayLayers devId=%u: layer %u → "\n'
        '                                "composition %d (%s sticky CLIENT)",\n'
        '                                devId_, layerId, compInt, isNew ? "NEW" : "already");\n'
        "                        }",
        "mirroring to client target",
        "single_layer_non_sticky",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    /* Report all sticky CLIENT layers (new ones trigger one-time transition) */\n"
        "    pendingClientLayers_ = stickyClientLayers_;\n"
        "    needsClientComposition_ = !pendingClientLayers_.empty();\n"
        "    needFlushFb = true;  /* always provide client target when numTypes > 0 */\n"
        "    return HDF_SUCCESS;",
        "    /* HWC2 spec: acceptDisplayChanges AFTER getChangedCompositionTypes. */\n"
        "    hwc2_compat_display_accept_changes(display_);\n"
        "\n"
        "    /* Commercial HarmonyOS 6 RSUniRender single-layer unified scanout:\n"
        "     * If QTI SDM/Iris7 forces the sole unified layer to CLIENT (GPU_TARGET)\n"
        "     * during sleep/wake, TimingSwitching, or 70 ms idle timeout, mirror that\n"
        "     * sole layer's REAL rendered buffer straight into client_target so SDM\n"
        "     * never scans out Commercial RSUniRender's unrendered all-zero client\n"
        "     * buffer (which previously caused black-screen-on-wake). */\n"
        "    if (layers_.size() == 1) {\n"
        "        g_singleLayerForcedClient[devId_] = true;\n"
        "        HybrisLayer* sole = layers_.begin()->second.get();\n"
        "        ANativeWindowBuffer mirrorBuf {};\n"
        "        native_handle_t* mirrorNh = nullptr;\n"
        "        int32_t mirrorFence = -1;\n"
        "        int primaryFd = -1;\n"
        "        if (sole && HybrisLayerCloneMirrorBuffer(sole, &mirrorBuf, &mirrorNh, &mirrorFence, &primaryFd)) {\n"
        "            uint32_t slot = 0;\n"
        "            auto sit = clientTargetSlots_.find(primaryFd);\n"
        "            if (sit != clientTargetSlots_.end()) {\n"
        "                slot = sit->second;\n"
        "            } else {\n"
        "                if (clientTargetSlots_.size() >= 32) {\n"
        "                    clientTargetSlots_.clear();\n"
        "                    nextClientSlot_ = 0;\n"
        "                }\n"
        "                slot = nextClientSlot_++;\n"
        "                clientTargetSlots_[primaryFd] = slot;\n"
        "            }\n"
        "            hwc2_error_t ctErr = hwc2_compat_display_set_client_target(\n"
        "                display_, slot, &mirrorBuf, mirrorFence, HAL_DATASPACE_UNKNOWN);\n"
        "            retiredHandles_.push_back(mirrorNh);\n"
        "            TrackRetiredMirrorFence(devId_, mirrorFence);\n"
        '            DISPLAY_LOGW("PrepareDisplayLayers devId=%u: mirrored sole layer %u fd=%d -> client_target slot=%u err=%d",\n'
        "                devId_, sole->GetId(), primaryFd, slot, ctErr);\n"
        "            pendingClientLayers_.clear();\n"
        "            needsClientComposition_ = false;\n"
        "            needFlushFb = false;\n"
        "            return HDF_SUCCESS;\n"
        "        }\n"
        "    }\n"
        "\n"
        "    /* Report all sticky CLIENT layers (new ones trigger one-time transition) */\n"
        "    pendingClientLayers_ = stickyClientLayers_;\n"
        "    needsClientComposition_ = !pendingClientLayers_.empty();\n"
        "    needFlushFb = true;  /* always provide client target when numTypes > 0 */\n"
        "    return HDF_SUCCESS;",
        "mirrored sole layer %u fd=%d -> client_target",
        "single_layer_client_target_mirror",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "int32_t HybrisDisplay::SetDisplayClientBuffer(const BufferHandle& buffer, int32_t fence)\n"
        "{\n"
        "    /*",
        "int32_t HybrisDisplay::SetDisplayClientBuffer(const BufferHandle& buffer, int32_t fence)\n"
        "{\n"
        "    /* Never let Commercial RSUniRender overwrite client_target with an empty\n"
        "     * all-zero dummy buffer when a sole unified layer already holds the real\n"
        "     * rendered frame. */\n"
        "    if (layers_.size() == 1) {\n"
        "        HybrisLayer* sole = layers_.begin()->second.get();\n"
        "        ANativeWindowBuffer mirrorBuf {};\n"
        "        native_handle_t* mirrorNh = nullptr;\n"
        "        int32_t mirrorFence = -1;\n"
        "        int primaryFd = -1;\n"
        "        if (sole && HybrisLayerCloneMirrorBuffer(sole, &mirrorBuf, &mirrorNh, &mirrorFence, &primaryFd)) {\n"
        "            uint32_t slot = 0;\n"
        "            auto sit = clientTargetSlots_.find(primaryFd);\n"
        "            if (sit != clientTargetSlots_.end()) {\n"
        "                slot = sit->second;\n"
        "            } else {\n"
        "                if (clientTargetSlots_.size() >= 32) {\n"
        "                    clientTargetSlots_.clear();\n"
        "                    nextClientSlot_ = 0;\n"
        "                }\n"
        "                slot = nextClientSlot_++;\n"
        "                clientTargetSlots_[primaryFd] = slot;\n"
        "            }\n"
        "            hwc2_error_t ctErr = hwc2_compat_display_set_client_target(\n"
        "                display_, slot, &mirrorBuf, mirrorFence, HAL_DATASPACE_UNKNOWN);\n"
        "            retiredHandles_.push_back(mirrorNh);\n"
        "            TrackRetiredMirrorFence(devId_, mirrorFence);\n"
        "            if (ctErr == HWC2_ERROR_NONE) {\n"
        "                return HDF_SUCCESS;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    /*",
        "Never let Commercial RSUniRender overwrite client_target",
        "client_buffer_single_layer_guard",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "        if (fd >= 0) {\n"
        "            layerIds.push_back(kv.first);\n"
        "            fences.push_back(fd);\n"
        "        }",
        "        if (fd >= 0) {\n"
        "            layerIds.push_back(kv.first);\n"
        "            fences.push_back(fd);\n"
        "            TrackReturnedFence(devId_, fd);\n"
        "        }",
        "TrackReturnedFence(devId_, fd);",
        "track_release_fences",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "int32_t HybrisDisplay::Commit(int32_t& fence)\n"
        "{\n"
        "    /* acceptDisplayChanges was already called in PrepareDisplayLayers */",
        "int32_t HybrisDisplay::Commit(int32_t& fence)\n"
        "{\n"
        "    /* acceptDisplayChanges was already called in PrepareDisplayLayers */\n"
        "    ClosePrevReturnedFences(devId_);",
        "/* acceptDisplayChanges was already called in PrepareDisplayLayers */\n    ClosePrevReturnedFences(devId_);",
        "commit_close_prev_fences",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int32_t presentFence = -1;\n"
        "    hwc2_error_t err = hwc2_compat_display_present(display_, &presentFence);",
        "    if (powerStatus_ != POWER_STATUS_ON) {\n"
        "        FreeRetired();\n"
        "        CloseRetiredMirrorFences(devId_);\n"
        "        fence = -1;\n"
        "        return HDF_SUCCESS;\n"
        "    }\n"
        "\n"
        "    int32_t presentFence = -1;\n"
        "    hwc2_error_t err = hwc2_compat_display_present(display_, &presentFence);",
        "    if (powerStatus_ != POWER_STATUS_ON) {\n        FreeRetired();\n        CloseRetiredMirrorFences(devId_);",
        "commit_skip_while_off",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    /* execute() has serialised (or dropped) every queued handle by now. */\n"
        "    FreeRetired();",
        "    /* execute() has serialised (or dropped) every queued handle by now. */\n"
        "    FreeRetired();\n"
        "    CloseRetiredMirrorFences(devId_);\n"
        "    if (g_singleLayerForcedClient[devId_]) {\n"
        "        g_singleLayerForcedClient[devId_] = false;\n"
        "        if (layers_.size() == 1) {\n"
        "            layers_.begin()->second->SetLayerCompositionType(COMPOSITION_DEVICE);\n"
        "        }\n"
        "    }",
        "CloseRetiredMirrorFences(devId_);\n    if (g_singleLayerForcedClient[devId_])",
        "commit_post_present_reset_single_layer_device",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    CompositionType compType = COMPOSITION_CLIENT;\n"
        "    if (info.type == LAYER_TYPE_CURSOR) {\n"
        "        compType = COMPOSITION_CURSOR;\n"
        "    }\n"
        "    layer->SetLayerCompositionType(compType);\n"
        "\n"
        "    /* Initial display frame covering the whole display */\n"
        "    HWC2DisplayConfig* cfg = hwc2_compat_display_get_active_config(display_);\n"
        "    if (cfg) {\n"
        "        IRect region = {0, 0, cfg->width, cfg->height};\n"
        "        layer->SetLayerRegion(region);\n"
        "        layer->SetLayerCrop(region);\n"
        "        free(cfg);\n"
        "    }\n"
        "\n"
        "    layers_[layerId] = std::move(layer);\n"
        "\n"
        "    /* Add to sticky set so PrepareDisplayLayers forces CLIENT before every\n"
        "     * validateDisplay call.  See Bug 8.16 comment above. */\n"
        "    stickyClientLayers_[layerId] = static_cast<int32_t>(HWC2::Composition::Client);\n"
        '    DISPLAY_LOGI("Created layer %u on display %u (sticky CLIENT, %zu total)",\n'
        "        layerId, devId_, stickyClientLayers_.size());",
        "    bool singleUnified = layers_.empty() && info.type != LAYER_TYPE_CURSOR;\n"
        "    CompositionType compType = singleUnified ? COMPOSITION_DEVICE : COMPOSITION_CLIENT;\n"
        "    if (info.type == LAYER_TYPE_CURSOR) {\n"
        "        compType = COMPOSITION_CURSOR;\n"
        "    }\n"
        "    layer->SetLayerCompositionType(compType);\n"
        "\n"
        "    /* Initial display frame covering the whole display */\n"
        "    HWC2DisplayConfig* cfg = hwc2_compat_display_get_active_config(display_);\n"
        "    if (cfg) {\n"
        "        IRect region = {0, 0, cfg->width, cfg->height};\n"
        "        layer->SetLayerRegion(region);\n"
        "        layer->SetLayerCrop(region);\n"
        "        free(cfg);\n"
        "    }\n"
        "\n"
        "    layers_[layerId] = std::move(layer);\n"
        "\n"
        "    if (!singleUnified) {\n"
        "        stickyClientLayers_[layerId] = static_cast<int32_t>(HWC2::Composition::Client);\n"
        "    }\n"
        '    DISPLAY_LOGI("Created layer %u on display %u (comp=%d, sticky=%zu)",\n'
        "        layerId, devId_, static_cast<int>(compType), stickyClientLayers_.size());",
        "bool singleUnified = layers_.empty()",
        "create_layer_single_unified_device",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    fence = presentFence;\n"
        "    return HDF_SUCCESS;",
        "    TrackReturnedFence(devId_, presentFence);\n"
        "    fence = presentFence;\n"
        "    return HDF_SUCCESS;",
        "TrackReturnedFence(devId_, presentFence);",
        "track_present_fence",
    )
    statuses.append(st)

    return src, statuses


def patch_hybris_composer_vdi_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Patch HybrisComposerVdiImpl::WriteBacklight for Commercial 0..65535 range."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "        uint32_t curRaw = 0;\n"
        "        if (ReadSysfsUint(g_backlightPath.c_str(), curRaw)) {\n"
        "            uint32_t curOhos = (curRaw * 255u + g_backlightMax / 2u) / g_backlightMax;\n"
        "            if (curOhos > 255u) curOhos = 255u;\n"
        "            g_backlightLast = curOhos;\n"
        "        }",
        "        constexpr uint32_t kOhosBacklightMax = 65535u;\n"
        "        uint32_t curRaw = 0;\n"
        "        if (ReadSysfsUint(g_backlightPath.c_str(), curRaw)) {\n"
        "            uint32_t curOhos = static_cast<uint32_t>(\n"
        "                (static_cast<uint64_t>(curRaw) * kOhosBacklightMax + g_backlightMax / 2u) /\n"
        "                g_backlightMax);\n"
        "            if (curOhos > kOhosBacklightMax) curOhos = kOhosBacklightMax;\n"
        "            g_backlightLast = curOhos;\n"
        "        }",
        "constexpr uint32_t kOhosBacklightMax = 65535u;",
        "probe_backlight_65535_scale",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "int32_t HybrisComposerVdiImpl::WriteBacklight(uint32_t level)\n"
        "{\n"
        "    if (level > 255u) {\n"
        "        level = 255u;\n"
        "    }",
        "int32_t HybrisComposerVdiImpl::WriteBacklight(uint32_t level)\n"
        "{\n"
        "    /* Commercial HarmonyOS 6 ALN-AL00 hdr_brightness_config.json uses 16-bit\n"
        "     * 0..65535 high-precision brightness (min=45 -> 2 nits, normalMax=57800 ->\n"
        "     * 600 nits, HBM max=65535 -> 1200 nits). */\n"
        "    constexpr uint32_t kOhosBacklightMax = 65535u;\n"
        "    if (level > kOhosBacklightMax) {\n"
        "        level = kOhosBacklightMax;\n"
        "    }",
        "Commercial HarmonyOS 6 ALN-AL00 hdr_brightness_config.json uses 16-bit",
        "write_backlight_clamp_65535",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    /* Scale 0..255 OHOS level to 0..max_brightness kernel range. */\n"
        "    uint32_t raw = (level * g_backlightMax + 127u) / 255u;\n"
        "    if (raw > g_backlightMax) {\n"
        "        raw = g_backlightMax;\n"
        "    }",
        "    /* Scale 0..65535 high-precision OHOS level to 0..max_brightness kernel range. */\n"
        "    uint32_t raw = 0u;\n"
        "    if (level > 0u) {\n"
        "        raw = static_cast<uint32_t>(\n"
        "            (static_cast<uint64_t>(level) * g_backlightMax + (kOhosBacklightMax / 2u)) /\n"
        "            kOhosBacklightMax);\n"
        "        if (raw == 0u) {\n"
        "            raw = 1u;\n"
        "        }\n"
        "        if (raw > g_backlightMax) {\n"
        "            raw = g_backlightMax;\n"
        "        }\n"
        "    }",
        "Scale 0..65535 high-precision OHOS level",
        "write_backlight_scale_65535",
    )
    statuses.append(st)

    return src, statuses


def patch_hybris_buffer_vdi_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Map PIXEL_FMT_YCBCR_420_SP (NV12) to QTI SM8650 linear NV12 (0x109)."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "        case 24: return HAL_PIXEL_FORMAT_YCBCR_420_888;  /* PIXEL_FMT_YCBCR_420_SP */",
        "        case 24: return 0x109;                         /* PIXEL_FMT_YCBCR_420_SP -> QTI HAL_PIXEL_FORMAT_YCbCr_420_SP (linear NV12) */",
        "case 24: return 0x109;",
        "buffer_vdi_nv12_0x109",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int ret = hybris_gralloc_allocate(\n"
        "        static_cast<int>(info.width),\n"
        "        static_cast<int>(info.height),\n"
        "        androidFormat,\n"
        "        androidUsage,\n"
        "        &nativeHandle,\n"
        "        &stride);",
        "    int ret = hybris_gralloc_allocate(\n"
        "        static_cast<int>(info.width),\n"
        "        static_cast<int>(info.height),\n"
        "        androidFormat,\n"
        "        androidUsage,\n"
        "        &nativeHandle,\n"
        "        &stride);\n"
        "    if ((ret != 0 || !nativeHandle) && androidFormat == 0x109) {\n"
        '        DISPLAY_LOGW("AllocMem: QTI NV12 0x109 failed (ret=%{public}d), trying 0x102 then 0x23", ret);\n'
        "        androidFormat = 0x102;\n"
        "        ret = hybris_gralloc_allocate(static_cast<int>(info.width), static_cast<int>(info.height),\n"
        "                                      androidFormat, androidUsage, &nativeHandle, &stride);\n"
        "        if (ret != 0 || !nativeHandle) {\n"
        "            androidFormat = HAL_PIXEL_FORMAT_YCBCR_420_888;\n"
        "            ret = hybris_gralloc_allocate(static_cast<int>(info.width), static_cast<int>(info.height),\n"
        "                                          androidFormat, androidUsage, &nativeHandle, &stride);\n"
        "        }\n"
        "    }",
        "QTI NV12 0x109 failed",
        "buffer_vdi_nv12_fallback",
    )
    statuses.append(st)

    return src, statuses


OHOS_WINDOW_AGE_TRACKER_HELPER = """#ifndef NATIVE_WINDOW_BUFFER_AGE
#define NATIVE_WINDOW_BUFFER_AGE 13
#endif

namespace {
/* Commercial HarmonyOS 6 RSUniRender (RenderContextGL::QueryEglBufferAge)
 * unconditionally calls eglQuerySurface(..., EGL_BUFFER_AGE_KHR, &age), which
 * Adreno eglSubDriverAndroid.so resolves via ANativeWindow_query(win, 13, &age).
 * Upstream libhybris BaseNativeWindow::_query hardcodes `*value = 2` for every
 * buffer, breaking 3-4 buffer swapchains and brand-new buffers (must return 0)
 * and causing retraction-animation ghosting/flickering. Track exact AOSP
 * per-buffer frame numbers externally so OhosNativeWindow ABI stays unchanged. */
struct HoaWindowAgeState {
    uint64_t nextFrameNumber = 1;
    std::unordered_map<const OhosNativeWindowBuffer*, uint64_t> bufferFrames;
    const OhosNativeWindowBuffer* dequeuedWrapper = nullptr;
    int dequeuedAge = 0;
};

std::mutex g_windowAgeMutex;
std::unordered_map<const OhosNativeWindow*, HoaWindowAgeState> g_windowAgeStates;
std::atomic<int (*)(const struct ANativeWindow*, int, int*)> g_baseAnwQuery{nullptr};
std::atomic<uint32_t> g_ageQueryLogCount{0};

int HoaOhosWindowQuery(const struct ANativeWindow* window, int what, int* value)
{
    if (what == NATIVE_WINDOW_BUFFER_AGE && window && value) {
        const OhosNativeWindow* self = static_cast<const OhosNativeWindow*>(window);
        int age = 0;
        {
            std::lock_guard<std::mutex> lock(g_windowAgeMutex);
            auto it = g_windowAgeStates.find(self);
            if (it != g_windowAgeStates.end() && it->second.dequeuedWrapper != nullptr) {
                age = it->second.dequeuedAge;
            }
        }
        *value = age;
        uint32_t seq = g_ageQueryLogCount.fetch_add(1, std::memory_order_relaxed);
        if (seq < 24) {
            HiLogPrint(LOG_CORE, LOG_INFO, LOG_DOMAIN, LOG_TAG,
                       "HoaOhosWindowQuery(BUFFER_AGE): win=%p age=%d seq=%u",
                       (const void*)self, age, seq);
        }
        return 0; /* NO_ERROR */
    }
    auto baseFn = g_baseAnwQuery.load(std::memory_order_acquire);
    if (baseFn) {
        return baseFn(window, what, value);
    }
    if (value) {
        *value = 0;
    }
    return -EINVAL;
}

void HoaInvalidateWindowAges(const OhosNativeWindow* win)
{
    std::lock_guard<std::mutex> lock(g_windowAgeMutex);
    auto it = g_windowAgeStates.find(win);
    if (it != g_windowAgeStates.end()) {
        it->second.bufferFrames.clear();
        it->second.dequeuedWrapper = nullptr;
        it->second.dequeuedAge = 0;
    }
}
} // namespace

/* ─── OhosNativeWindow ───────────────────────────────────────────────────── */"""


def patch_ohos_window_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Patch ohos_window_hmos6.cpp for SM8650 QTI NV12 (0x109) + exact AOSP buffer age."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "        case 24: return 0x23;       /* PIXEL_FMT_YCBCR_420_SP -> HAL_PIXEL_FORMAT_YCBCR_420_888 */",
        "        case 24: return 0x109;      /* PIXEL_FMT_YCBCR_420_SP -> QTI linear NV12 (QCTPIXELFORMAT_NV12) */",
        "case 24: return 0x109;",
        "ohos_window_nv12_0x109",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "#include <algorithm>",
        "#include <algorithm>\n#include <atomic>\n#include <unordered_map>",
        "#include <unordered_map>",
        "ohos_window_age_includes",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "/* ─── OhosNativeWindow ───────────────────────────────────────────────────── */",
        OHOS_WINDOW_AGE_TRACKER_HELPER,
        "HoaOhosWindowQuery",
        "ohos_window_age_tracker_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    initializeDefaults();\n}\n\nOhosNativeWindow::~OhosNativeWindow()",
        "    initializeDefaults();\n"
        "    if (ANativeWindow::query && ANativeWindow::query != &HoaOhosWindowQuery) {\n"
        "        g_baseAnwQuery.store(ANativeWindow::query, std::memory_order_release);\n"
        "    }\n"
        "    ANativeWindow::query = &HoaOhosWindowQuery;\n"
        "    {\n"
        "        std::lock_guard<std::mutex> ageLock(g_windowAgeMutex);\n"
        "        g_windowAgeStates[this] = HoaWindowAgeState{};\n"
        "    }\n"
        "}\n\nOhosNativeWindow::~OhosNativeWindow()",
        "ANativeWindow::query = &HoaOhosWindowQuery;",
        "ohos_window_ctor_install_query_hook",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        '    freeBuffers("dtor");\n\n    if (m_nativeWindow) {',
        '    freeBuffers("dtor");\n'
        "    {\n"
        "        std::lock_guard<std::mutex> ageLock(g_windowAgeMutex);\n"
        "        g_windowAgeStates.erase(this);\n"
        "    }\n\n"
        "    if (m_nativeWindow) {",
        "g_windowAgeStates.erase(this);",
        "ohos_window_dtor_cleanup_age_state",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    } else {\n"
        "        wrapper = it->second;\n"
        "    }\n"
        "\n"
        "    *buffer = wrapper;\n"
        "    *fenceFd = fence;",
        "    } else {\n"
        "        wrapper = it->second;\n"
        "    }\n"
        "\n"
        "    {\n"
        "        bool slotReallocated = (it == m_bufferMap.end());\n"
        "        if (!slotReallocated) {\n"
        "            BufferHandle* curBh = GetBufferHandleFromNative(ohBuffer);\n"
        "            if (!curBh || curBh->width != wrapper->ANativeWindowBuffer::width ||\n"
        "                curBh->height != wrapper->ANativeWindowBuffer::height ||\n"
        "                OhosFormatToAndroid(curBh->format) != wrapper->ANativeWindowBuffer::format) {\n"
        "                slotReallocated = true;\n"
        "            }\n"
        "        }\n"
        "        std::lock_guard<std::mutex> ageLock(g_windowAgeMutex);\n"
        "        HoaWindowAgeState& st = g_windowAgeStates[this];\n"
        "        if (slotReallocated) {\n"
        "            st.bufferFrames[wrapper] = 0;\n"
        "        }\n"
        "        uint64_t lastFrame = 0;\n"
        "        auto fit = st.bufferFrames.find(wrapper);\n"
        "        if (fit != st.bufferFrames.end()) {\n"
        "            lastFrame = fit->second;\n"
        "        }\n"
        "        int age = 0;\n"
        "        if (lastFrame != 0 && st.nextFrameNumber > lastFrame) {\n"
        "            uint64_t diff = st.nextFrameNumber - lastFrame;\n"
        "            age = (diff <= 16) ? static_cast<int>(diff) : 0;\n"
        "        }\n"
        "        st.dequeuedWrapper = wrapper;\n"
        "        st.dequeuedAge = age;\n"
        "    }\n"
        "\n"
        "    *buffer = wrapper;\n"
        "    *fenceFd = fence;",
        "st.dequeuedAge = age;",
        "ohos_window_dequeue_compute_age",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int result = NativeWindowFlushBuffer(m_nativeWindow, ohBuffer, fenceFd, dirty);\n"
        "    if (result != 0) {\n"
        '        HYBRIS_ERROR("NativeWindowFlushBuffer failed: %d", result);\n'
        "    }\n"
        "    return result;",
        "    int result = NativeWindowFlushBuffer(m_nativeWindow, ohBuffer, fenceFd, dirty);\n"
        "    if (result != 0) {\n"
        '        HYBRIS_ERROR("NativeWindowFlushBuffer failed: %d", result);\n'
        "    } else {\n"
        "        std::lock_guard<std::mutex> ageLock(g_windowAgeMutex);\n"
        "        HoaWindowAgeState& st = g_windowAgeStates[this];\n"
        "        st.bufferFrames[wrapper] = st.nextFrameNumber++;\n"
        "        if (st.dequeuedWrapper == wrapper) {\n"
        "            st.dequeuedWrapper = nullptr;\n"
        "            st.dequeuedAge = 0;\n"
        "        }\n"
        "    }\n"
        "    return result;",
        "st.bufferFrames[wrapper] = st.nextFrameNumber++;",
        "ohos_window_queue_advance_frame_number",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int result = NativeWindowCancelBuffer(m_nativeWindow, ohBuffer);\n"
        "    if (result != 0) {\n"
        '        HYBRIS_ERROR("NativeWindowCancelBuffer failed: %d", result);\n'
        "    }\n",
        "    int result = NativeWindowCancelBuffer(m_nativeWindow, ohBuffer);\n"
        "    if (result != 0) {\n"
        '        HYBRIS_ERROR("NativeWindowCancelBuffer failed: %d", result);\n'
        "    }\n"
        "    {\n"
        "        std::lock_guard<std::mutex> ageLock(g_windowAgeMutex);\n"
        "        auto ageIt = g_windowAgeStates.find(this);\n"
        "        if (ageIt != g_windowAgeStates.end() && ageIt->second.dequeuedWrapper == wrapper) {\n"
        "            ageIt->second.dequeuedWrapper = nullptr;\n"
        "            ageIt->second.dequeuedAge = 0;\n"
        "        }\n"
        "    }\n",
        "ageIt->second.dequeuedWrapper == wrapper",
        "ohos_window_cancel_clear_dequeued",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    std::lock_guard<std::mutex> lock(m_mutex);\n"
        "    m_width = width;\n"
        "    m_height = height;\n"
        "    m_format = format;\n"
        "    m_crop = {0, 0, width, height};\n"
        "    return 0;",
        "    std::lock_guard<std::mutex> lock(m_mutex);\n"
        "    if (m_width != width || m_height != height || m_format != format) {\n"
        "        HoaInvalidateWindowAges(this);\n"
        "    }\n"
        "    m_width = width;\n"
        "    m_height = height;\n"
        "    m_format = format;\n"
        "    m_crop = {0, 0, width, height};\n"
        "    return 0;",
        "if (m_width != width || m_height != height || m_format != format)",
        "ohos_window_set_geometry_invalidate_age",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    m_bufferMap.clear();\n"
        "    HiLogPrint(LOG_CORE, LOG_DEBUG, LOG_DOMAIN, LOG_TAG,\n"
        '               "freeBuffers[%s]: done win=%p", caller ? caller : "?", this);',
        "    m_bufferMap.clear();\n"
        "    HoaInvalidateWindowAges(this);\n"
        "    HiLogPrint(LOG_CORE, LOG_DEBUG, LOG_DOMAIN, LOG_TAG,\n"
        '               "freeBuffers[%s]: done win=%p", caller ? caller : "?", this);',
        "m_bufferMap.clear();\n    HoaInvalidateWindowAges(this);",
        "ohos_window_free_buffers_invalidate_age",
    )
    statuses.append(st)

    return src, statuses


def patch_audio_primary_vdi_pacing_source(src: str) -> tuple[str, list[str]]:
    """Add exact CLOCK_MONOTONIC real-time PCM pacing to audio_primary_vdi.c."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "#include <time.h>",
        "#include <errno.h>\n#include <time.h>\n\n"
        "static int64_t hoa_now_ns(void)\n"
        "{\n"
        "    struct timespec ts;\n"
        "    clock_gettime(CLOCK_MONOTONIC, &ts);\n"
        "    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;\n"
        "}\n\n"
        "static void hoa_pace_pcm(int64_t *next_deadline_ns, bool *pacing_active,\n"
        "                         const volatile bool *stop_flag, uint64_t nframes,\n"
        "                         uint32_t sample_rate, float speed)\n"
        "{\n"
        "    if (nframes == 0)\n"
        "        return;\n"
        "    uint32_t rate = (sample_rate >= 8000u && sample_rate <= 384000u) ? sample_rate : 48000u;\n"
        "    double spd = (speed >= 0.25f && speed <= 4.0f) ? (double)speed : 1.0;\n"
        "    int64_t dur_ns = (int64_t)((double)nframes * 1000000000.0 / ((double)rate * spd));\n"
        "    if (dur_ns <= 0)\n"
        "        return;\n"
        "    if (dur_ns > 500000000LL)\n"
        "        dur_ns = 500000000LL;\n"
        "    int64_t now = hoa_now_ns();\n"
        "    if (!*pacing_active || (now - *next_deadline_ns) > 250000000LL || (*next_deadline_ns - now) > 1000000000LL) {\n"
        "        *next_deadline_ns = now;\n"
        "        *pacing_active = true;\n"
        "    }\n"
        "    *next_deadline_ns += dur_ns;\n"
        "    if (*next_deadline_ns > now) {\n"
        "        struct timespec target;\n"
        "        target.tv_sec = (time_t)(*next_deadline_ns / 1000000000LL);\n"
        "        target.tv_nsec = (long)(*next_deadline_ns % 1000000000LL);\n"
        "        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &target, NULL) == EINTR) {\n"
        "            if (stop_flag && *stop_flag)\n"
        "                break;\n"
        "        }\n"
        "    }\n"
        "}",
        "hoa_pace_pcm(",
        "audio_vdi_pace_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    uint32_t bufferSize;\n"
        "    uint64_t totalFrames;\n"
        "};\n"
        "\n"
        "static int32_t rnd_GetLatency",
        "    uint32_t bufferSize;\n"
        "    uint64_t totalFrames;\n"
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive;\n"
        "};\n"
        "\n"
        "static int32_t rnd_GetLatency",
        "int64_t nextDeadlineNs;\n    bool pacingActive;",
        "audio_vdi_render_fields",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,\n"
        "                               uint32_t frameLen, uint64_t *replyBytes)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r || !frame || !replyBytes) return HDF_ERR_INVALID_PARAM;\n"
        "    uint64_t fsz = calc_frame_size(&r->attrs);\n"
        "    r->totalFrames += (fsz > 0) ? (frameLen / fsz) : 0;\n"
        "    *replyBytes = frameLen;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,\n"
        "                               uint32_t frameLen, uint64_t *replyBytes)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r || !frame || !replyBytes) return HDF_ERR_INVALID_PARAM;\n"
        "    uint64_t fsz = calc_frame_size(&r->attrs);\n"
        "    uint64_t nframes = (fsz > 0) ? (frameLen / fsz) : 0;\n"
        "    hoa_pace_pcm(&r->nextDeadlineNs, &r->pacingActive, &r->paused,\n"
        "                 nframes, r->attrs.sampleRate, r->speed);\n"
        "    r->totalFrames += nframes;\n"
        "    *replyBytes = frameLen;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "hoa_pace_pcm(&r->nextDeadlineNs",
        "audio_vdi_render_pacing",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_Start(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = true;\n"
        "    r->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Stop(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = false;\n"
        "    r->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Pause(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = true;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Resume(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Flush(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n"
        "}",
        "static int32_t rnd_Start(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = true;\n"
        "    r->paused = false;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Stop(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = false;\n"
        "    r->paused = false;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Pause(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = true;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Resume(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = false;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Flush(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "r->pacingActive = false;\n    return HDF_SUCCESS;\n}\n\nstatic int32_t rnd_Stop",
        "audio_vdi_render_lifecycle_reset",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    uint32_t bufferSize;\n"
        "    uint64_t totalFrames;\n"
        "};\n"
        "\n"
        "static int32_t cap_CaptureFrame",
        "    uint32_t bufferSize;\n"
        "    uint64_t totalFrames;\n"
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive; /* capture */\n"
        "};\n"
        "\n"
        "static int32_t cap_CaptureFrame",
        "bool pacingActive; /* capture */",
        "audio_vdi_capture_fields",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    uint64_t fsz = calc_frame_size(&c->attrs);\n"
        "    c->totalFrames += (fsz > 0) ? (n / fsz) : 0;\n"
        "    *replyBytes = n;",
        "    uint64_t fsz = calc_frame_size(&c->attrs);\n"
        "    uint64_t nframes = (fsz > 0) ? (n / fsz) : 0;\n"
        "    hoa_pace_pcm(&c->nextDeadlineNs, &c->pacingActive, &c->paused,\n"
        "                 nframes, c->attrs.sampleRate, 1.0f);\n"
        "    c->totalFrames += nframes;\n"
        "    *replyBytes = n;",
        "hoa_pace_pcm(&c->nextDeadlineNs",
        "audio_vdi_capture_pacing",
    )
    statuses.append(st)

    return src, statuses


def patch_hybris_layer_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Patch hybris_layer_hmos6.cpp for SM8650 QTI NV12 (0x109) + single-layer mirror."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "#include <cstdlib>",
        "#include <cstdlib>\n#include <mutex>\n#include <unistd.h>\n#include <unordered_map>",
        "#include <mutex>\n#include <unistd.h>\n#include <unordered_map>",
        "hybris_layer_mirror_includes",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "        case 24: nb->buf.format = 0x23; break;       /* YCBCR_420_SP -> YCBCR_420_888 (NV12) */",
        "        case 24: nb->buf.format = 0x109; break;      /* YCBCR_420_SP -> QTI linear NV12 (QCTPIXELFORMAT_NV12) */",
        "case 24: nb->buf.format = 0x109;",
        "hybris_layer_nv12_0x109",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "void HybrisLayer::FreeNativeBuffer(HybrisNativeBuffer* buffer)\n"
        "{\n"
        "    delete buffer;\n"
        "}",
        "namespace {\n"
        "struct LayerMirrorEntry {\n"
        "    HybrisNativeBuffer* nb = nullptr;\n"
        "    int primaryFd = -1;\n"
        "    int32_t acquireFenceDup = -1;\n"
        "};\n"
        "std::mutex g_layerMirrorMtx;\n"
        "std::unordered_map<const HybrisLayer*, LayerMirrorEntry> g_layerMirrors;\n"
        "} // namespace\n"
        "\n"
        "bool HybrisLayerCloneMirrorBuffer(const HybrisLayer* layer,\n"
        "                                  ANativeWindowBuffer* outBuf,\n"
        "                                  native_handle_t** outHandleClone,\n"
        "                                  int32_t* outFenceDup,\n"
        "                                  int* outPrimaryFd)\n"
        "{\n"
        "    if (!layer || !outBuf || !outHandleClone || !outFenceDup || !outPrimaryFd) {\n"
        "        return false;\n"
        "    }\n"
        "    std::lock_guard<std::mutex> lk(g_layerMirrorMtx);\n"
        "    auto it = g_layerMirrors.find(layer);\n"
        "    if (it == g_layerMirrors.end() || !it->second.nb || !it->second.nb->handle) {\n"
        "        return false;\n"
        "    }\n"
        "    const HybrisNativeBuffer* srcNb = it->second.nb;\n"
        "    const native_handle_t* srcNh = srcNb->handle;\n"
        "    native_handle_t* cloneNh = native_handle_create(srcNh->numFds, srcNh->numInts);\n"
        "    if (!cloneNh) {\n"
        "        return false;\n"
        "    }\n"
        "    size_t count = static_cast<size_t>(srcNh->numFds + srcNh->numInts);\n"
        "    if (count > 0) {\n"
        "        memcpy(cloneNh->data, srcNh->data, count * sizeof(int));\n"
        "    }\n"
        "    *outBuf = srcNb->buf;\n"
        "    outBuf->handle = cloneNh;\n"
        "    *outHandleClone = cloneNh;\n"
        "    *outFenceDup = (it->second.acquireFenceDup >= 0) ? ::dup(it->second.acquireFenceDup) : -1;\n"
        "    *outPrimaryFd = it->second.primaryFd;\n"
        "    return true;\n"
        "}\n"
        "\n"
        "void HybrisLayer::FreeNativeBuffer(HybrisNativeBuffer* buffer)\n"
        "{\n"
        "    delete buffer;\n"
        "}",
        "HybrisLayerCloneMirrorBuffer",
        "hybris_layer_mirror_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "HybrisLayer::~HybrisLayer()\n"
        "{\n"
        "    delete currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nullptr;\n"
        "}",
        "HybrisLayer::~HybrisLayer()\n"
        "{\n"
        "    {\n"
        "        std::lock_guard<std::mutex> lk(g_layerMirrorMtx);\n"
        "        auto it = g_layerMirrors.find(this);\n"
        "        if (it != g_layerMirrors.end()) {\n"
        "            if (it->second.acquireFenceDup >= 0) {\n"
        "                ::close(it->second.acquireFenceDup);\n"
        "            }\n"
        "            g_layerMirrors.erase(it);\n"
        "        }\n"
        "    }\n"
        "    delete currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nullptr;\n"
        "}",
        "HybrisLayer::~HybrisLayer()\n{\n    {\n        std::lock_guard<std::mutex> lk(g_layerMirrorMtx);",
        "hybris_layer_dtor_clear_mirror",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    delete currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nb;",
        "    {\n"
        "        std::lock_guard<std::mutex> lk(g_layerMirrorMtx);\n"
        "        auto& entry = g_layerMirrors[this];\n"
        "        if (entry.acquireFenceDup >= 0) {\n"
        "            ::close(entry.acquireFenceDup);\n"
        "        }\n"
        "        entry.nb = nb;\n"
        "        entry.primaryFd = buffer.fd;\n"
        "        entry.acquireFenceDup = (fence >= 0) ? ::dup(fence) : -1;\n"
        "    }\n"
        "    delete currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nb;",
        "entry.acquireFenceDup = (fence >= 0) ? ::dup(fence) : -1;",
        "hybris_layer_record_mirror_buffer",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "HybrisNativeBuffer* HybrisLayer::TakeCurrentBuffer()\n"
        "{\n"
        "    HybrisNativeBuffer* nb = currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nullptr;\n"
        "    return nb;\n"
        "}",
        "HybrisNativeBuffer* HybrisLayer::TakeCurrentBuffer()\n"
        "{\n"
        "    {\n"
        "        std::lock_guard<std::mutex> lk(g_layerMirrorMtx);\n"
        "        auto it = g_layerMirrors.find(this);\n"
        "        if (it != g_layerMirrors.end()) {\n"
        "            if (it->second.acquireFenceDup >= 0) {\n"
        "                ::close(it->second.acquireFenceDup);\n"
        "            }\n"
        "            g_layerMirrors.erase(it);\n"
        "        }\n"
        "    }\n"
        "    HybrisNativeBuffer* nb = currentLayerBuffer_;\n"
        "    currentLayerBuffer_ = nullptr;\n"
        "    return nb;\n"
        "}",
        "HybrisLayer::TakeCurrentBuffer()\n{\n    {\n        std::lock_guard<std::mutex> lk(g_layerMirrorMtx);",
        "hybris_layer_take_clear_mirror",
    )
    statuses.append(st)

    return src, statuses


def patch_hooks_hmos6_source(src: str) -> tuple[str, list[str]]:
    """Patch hooks_hmos6.c for SM8650 AudioReach redirects + musl/Bionic TLS warmup."""
    statuses: list[str] = []

    src, st = _apply_step(
        src,
        "static int _hybris_hook_pthread_create(pthread_t *thread, const pthread_attr_t *__attr,\n"
        "                             void *(*start_routine)(void*), void *arg)\n"
        "{\n"
        "    pthread_attr_t *realattr = NULL;\n"
        "\n"
        '    TRACE_HOOK("thread %p attr %p", thread, __attr);\n'
        "\n"
        "    if (__attr != NULL)\n"
        "        realattr = (pthread_attr_t *) *(uintptr_t *) __attr;\n"
        "\n"
        "    return pthread_create(thread, realattr, start_routine, arg);\n"
        "}",
        "struct hoa_pthread_wrap_arg {\n"
        "    void *(*fn)(void *);\n"
        "    void *arg;\n"
        "};\n"
        "\n"
        "static const char *redirect_path(const char *pathname);\n"
        "\n"
        "static void *hoa_hybris_pthread_trampoline(void *p)\n"
        "{\n"
        "    struct hoa_pthread_wrap_arg wa = *(struct hoa_pthread_wrap_arg *)p;\n"
        "    free(p);\n"
        "    /* Warm up OHOS musl per-thread allocator/TLS slot at TPIDR_EL0+0x28 BEFORE\n"
        "     * entering Bionic code whose -fstack-protector reads [TPIDR_EL0+0x28] as\n"
        "     * its stack guard canary on function entry and exit (prevents false-positive\n"
        "     * SIGABRT in libqmi_cci.so / libar-pal.so / AudioReach worker threads). */\n"
        "    volatile void *warm = calloc(1, 64);\n"
        "    free((void *)warm);\n"
        '    (void)redirect_path("/vendor/etc/card-defs.xml");\n'
        "    return wa.fn(wa.arg);\n"
        "}\n"
        "\n"
        "static int _hybris_hook_pthread_create(pthread_t *thread, const pthread_attr_t *__attr,\n"
        "                             void *(*start_routine)(void*), void *arg)\n"
        "{\n"
        "    pthread_attr_t *realattr = NULL;\n"
        "\n"
        '    TRACE_HOOK("thread %p attr %p", thread, __attr);\n'
        "\n"
        "    if (__attr != NULL)\n"
        "        realattr = (pthread_attr_t *) *(uintptr_t *) __attr;\n"
        "\n"
        "    struct hoa_pthread_wrap_arg *wa = malloc(sizeof(*wa));\n"
        "    if (!wa)\n"
        "        return pthread_create(thread, realattr, start_routine, arg);\n"
        "    wa->fn = start_routine;\n"
        "    wa->arg = arg;\n"
        "    int rc = pthread_create(thread, realattr, hoa_hybris_pthread_trampoline, wa);\n"
        "    if (rc != 0)\n"
        "        free(wa);\n"
        "    return rc;\n"
        "}",
        "hoa_hybris_pthread_trampoline",
        "hooks_pthread_create_tls_warmup",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        '    { "/vendor/etc/mem_logger_config.xml", "/android/vendor/etc/mem_logger_config.xml" },\n'
        '    { NULL, NULL }',
        '    { "/vendor/etc/mem_logger_config.xml", "/android/vendor/etc/mem_logger_config.xml" },\n'
        '    { "/vendor/etc/microphone_characteristics.xml", "/android/vendor/etc/microphone_characteristics.xml" },\n'
        '    { "/data/vendor/audio_dsp", "/android/data/vendor/audio_dsp" },\n'
        '    { "/data/vendor/audio", "/android/data/vendor/audio" },\n'
        '    { "/data/misc/audio", "/android/data/misc/audio" },\n'
        '    { NULL, NULL }',
        '"/data/vendor/audio_dsp"',
        "hooks_sm8650_pal_odm_redirects",
    )
    statuses.append(st)

    return src, statuses


AUDIO_HYBRIS_BRIDGE_BLOCK = r"""#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
#include <hardware/audio.h>
#include <hardware/hardware.h>

typedef int (*hoa_hilog_print_fn)(int type, int level, unsigned int domain,
                                  const char *tag, const char *fmt, ...);
static hoa_hilog_print_fn g_hoa_hilog = NULL;
static pthread_mutex_t g_hw_audio_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct audio_hw_device *g_hw_adev = NULL;
static bool g_hw_init_started = false;
static bool g_hw_init_done = false;
static bool g_hw_mic_mute = false;
static uint32_t g_hw_stream_handle = 1;

static void hoa_audio_log(const char *msg, int code)
{
    if (!g_hoa_hilog) {
        void *h = dlopen("libhilog.so", RTLD_LAZY | RTLD_NOLOAD);
        if (!h) h = dlopen("libhilog.so", RTLD_LAZY);
        if (h) g_hoa_hilog = (hoa_hilog_print_fn)dlsym(h, "HiLogPrint");
    }
    if (g_hoa_hilog) {
        g_hoa_hilog(3 /* LOG_CORE */, 5 /* LOG_WARN */, 0xD002B00u, "HoaAudioVdi",
                    "%{public}s (rc=%{public}d)", msg, code);
    }
}

static void hoa_bootstrap_hybris_env(void)
{
    setenv("HYBRIS_LINKER_DIR", "/chip_prod/lib64/hybris/linker", 0);
    setenv("HYBRIS_LD_LIBRARY_PATH",
           "/android/odm/lib64:/android/vendor/lib64:/android/vendor/lib64/hw:"
           "/android/vendor/lib64/soundfx:/android/system/lib64:"
           "/apex/com.android.vndk.v34/lib64:/apex/com.android.i18n/lib64:"
           "/apex/com.android.runtime/lib64/bionic",
           0);
}

static void hoa_warm_musl_tls_slot(void)
{
    static __thread bool warmed = false;
    if (!warmed) {
        warmed = true;
        volatile void *w = calloc(1, 64);
        free((void *)w);
    }
}

static void *hoa_hw_audio_init_thread(void *arg)
{
    (void)arg;
    hoa_warm_musl_tls_slot();
    hoa_bootstrap_hybris_env();

    /* Wait up to 150s for postboot ADSP + FastRPC + snd_card bring-up without blocking audio_host. */
    for (int i = 0; i < 300; ++i) {
        if (access("/dev/snd/controlC0", R_OK | W_OK) == 0 &&
            access("/dev/aud_pasthru_adsp", R_OK | W_OK) == 0 &&
            access("/dev/adsprpc-smd", R_OK | W_OK) == 0 &&
            access("/sys/kernel/snd_card/card_state", R_OK) == 0) {
            break;
        }
        usleep(500000);
    }
    if (access("/dev/snd/controlC0", R_OK | W_OK) != 0) {
        hoa_audio_log("controlC0 not accessible; staying on paced fallback", errno);
        pthread_mutex_lock(&g_hw_audio_mtx);
        g_hw_init_done = true;
        pthread_mutex_unlock(&g_hw_audio_mtx);
        return NULL;
    }

    void *hc = dlopen("/chip_prod/lib64/hybris/libhybris-common.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (!hc) {
        hoa_audio_log("dlopen(libhybris-common.z.so) failed", -1);
    }

    const struct hw_module_t *mod = NULL;
    void *libhw = dlopen("/chip_prod/lib64/hybris/libhardware.z.so", RTLD_NOW | RTLD_GLOBAL);
    if (libhw) {
        typedef int (*hw_get_by_class_fn)(const char *, const char *, const struct hw_module_t **);
        hw_get_by_class_fn fn = (hw_get_by_class_fn)dlsym(libhw, "hw_get_module_by_class");
        if (fn) {
            int rc = fn("audio", "primary", &mod);
            hoa_audio_log("hw_get_module_by_class(audio.primary)", rc);
        }
    }

    if (!mod && hc) {
        typedef void *(*android_dlopen_fn)(const char *, int);
        typedef void *(*android_dlsym_fn)(void *, const char *);
        typedef const char *(*android_dlerror_fn)(void);
        android_dlopen_fn adlopen = (android_dlopen_fn)dlsym(hc, "android_dlopen");
        android_dlsym_fn adlsym = (android_dlsym_fn)dlsym(hc, "android_dlsym");
        android_dlerror_fn adlerr = (android_dlerror_fn)dlsym(hc, "android_dlerror");
        if (adlopen && adlsym) {
            void *ah = adlopen("/android/vendor/lib64/hw/audio.primary.pineapple.so", RTLD_NOW);
            if (ah) {
                mod = (const struct hw_module_t *)adlsym(ah, "HMI");
                hoa_audio_log("direct android_dlopen(audio.primary.pineapple.so) HMI", mod ? 0 : -2);
            } else {
                const char *err = adlerr ? adlerr() : "unknown";
                hoa_audio_log(err ? err : "direct android_dlopen(audio.primary.pineapple.so) failed", -1);
            }
        }
    }

    struct audio_hw_device *adev = NULL;
    if (mod && mod->methods && mod->methods->open) {
        struct hw_device_t *dev = NULL;
        int rc = mod->methods->open(mod, AUDIO_HARDWARE_INTERFACE, &dev);
        hoa_audio_log("audio_hw_device_open(pineapple)", rc);
        if (rc == 0 && dev) {
            adev = (struct audio_hw_device *)dev;
            if (adev->init_check) {
                int irc = adev->init_check(adev);
                hoa_audio_log("audio_hw_device->init_check", irc);
                if (irc != 0) {
                    if (dev->close) dev->close(dev);
                    adev = NULL;
                }
            }
            if (adev && adev->set_master_volume) {
                (void)adev->set_master_volume(adev, 1.0f);
            }
            if (adev && adev->set_mode) {
                (void)adev->set_mode(adev, AUDIO_MODE_NORMAL);
            }
            if (adev && adev->set_mic_mute) {
                (void)adev->set_mic_mute(adev, g_hw_mic_mute);
            }
        }
    }

    pthread_mutex_lock(&g_hw_audio_mtx);
    g_hw_adev = adev;
    g_hw_init_done = true;
    pthread_mutex_unlock(&g_hw_audio_mtx);
    hoa_audio_log(adev ? "OnePlus 12 audio.primary.pineapple READY" : "audio.primary unavailable; using paced fallback", adev ? 0 : -1);
    return NULL;
}

static void hoa_start_hw_audio_init_once(void)
{
    pthread_mutex_lock(&g_hw_audio_mtx);
    if (!g_hw_init_started) {
        g_hw_init_started = true;
        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, hoa_hw_audio_init_thread, NULL) != 0) {
            g_hw_init_done = true;
        }
        pthread_attr_destroy(&attr);
    }
    pthread_mutex_unlock(&g_hw_audio_mtx);
}

static inline int16_t hoa_clamp_s16(int32_t v)
{
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

static void hoa_scale_pcm_s16(int16_t *dst, const int16_t *src, size_t samples, float gain)
{
    if (gain <= 0.0001f) {
        memset(dst, 0, samples * sizeof(int16_t));
        return;
    }
    if (gain >= 0.999f) {
        memcpy(dst, src, samples * sizeof(int16_t));
        return;
    }
    for (size_t i = 0; i < samples; ++i) {
        dst[i] = hoa_clamp_s16((int32_t)((float)src[i] * gain));
    }
}
"""


def patch_audio_primary_vdi_hybris_source(src: str) -> tuple[str, list[str]]:
    """Upgrade audio_primary_vdi.c with pacing + non-blocking OnePlus 12 audio.primary.pineapple bridge."""
    src, statuses = patch_audio_primary_vdi_pacing_source(src)

    src, st = _apply_step(
        src,
        "static int64_t hoa_now_ns(void)",
        AUDIO_HYBRIS_BRIDGE_BLOCK + "\nstatic int64_t hoa_now_ns(void)",
        "hoa_hw_audio_init_thread",
        "audio_vdi_hybris_bridge_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive;\n"
        "};\n"
        "\n"
        "static int32_t rnd_GetLatency",
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive;\n"
        "    struct audio_stream_out *hwStream;\n"
        "    bool hwOpenAttempted;\n"
        "    bool hwHasVolume;\n"
        "    bool hwWriteErrLogged;\n"
        "    bool volumeExplicit;\n"
        "    int16_t *scaleBuf;\n"
        "    size_t scaleBufBytes;\n"
        "};\n"
        "\n"
        "static int32_t rnd_GetLatency",
        "struct audio_stream_out *hwStream;",
        "audio_vdi_render_hw_fields",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,",
        "static size_t hoa_convert_to_s16_stereo(int16_t *dst, const void *src, uint64_t nframes,\n"
        "                                        enum AudioFormatVdi fmt, uint32_t inCh, float gain)\n"
        "{\n"
        "    if (inCh == 0u) inCh = 2u;\n"
        "    if (gain <= 0.0001f) {\n"
        "        memset(dst, 0, (size_t)nframes * 2u * sizeof(int16_t));\n"
        "        return (size_t)nframes * 4u;\n"
        "    }\n"
        "    bool applyGain = (gain < 0.999f);\n"
        "    for (uint64_t f = 0; f < nframes; ++f) {\n"
        "        int32_t l = 0, r = 0;\n"
        "        if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT) {\n"
        "            const int32_t *p = (const int32_t *)src + f * inCh;\n"
        "            l = p[0] >> 16;\n"
        "            r = (inCh >= 2u ? p[1] : p[0]) >> 16;\n"
        "        } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) {\n"
        "            const int16_t *p = (const int16_t *)src + f * inCh;\n"
        "            l = p[0];\n"
        "            r = (inCh >= 2u ? p[1] : p[0]);\n"
        "        } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) {\n"
        "            const uint8_t *p = (const uint8_t *)src + f * inCh * 3u;\n"
        "            l = (int16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));\n"
        "            if (inCh >= 2u) {\n"
        "                r = (int16_t)((uint16_t)p[4] | ((uint16_t)p[5] << 8));\n"
        "            } else {\n"
        "                r = l;\n"
        "            }\n"
        "        } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {\n"
        "            const float *p = (const float *)src + f * inCh;\n"
        "            float fl = p[0], fr = (inCh >= 2u ? p[1] : p[0]);\n"
        "            if (fl > 1.0f) fl = 1.0f; else if (fl < -1.0f) fl = -1.0f;\n"
        "            if (fr > 1.0f) fr = 1.0f; else if (fr < -1.0f) fr = -1.0f;\n"
        "            l = (int32_t)(fl * 32767.0f);\n"
        "            r = (int32_t)(fr * 32767.0f);\n"
        "        } else if (fmt == AUDIO_VDI_FORMAT_TYPE_PCM_8_BIT) {\n"
        "            const uint8_t *p = (const uint8_t *)src + f * inCh;\n"
        "            l = ((int32_t)p[0] - 128) << 8;\n"
        "            r = (inCh >= 2u ? (((int32_t)p[1] - 128) << 8) : l);\n"
        "        }\n"
        "        if (applyGain) {\n"
        "            l = (int32_t)((float)l * gain);\n"
        "            r = (int32_t)((float)r * gain);\n"
        "        }\n"
        "        dst[2u * f] = hoa_clamp_s16(l);\n"
        "        dst[2u * f + 1u] = hoa_clamp_s16(r);\n"
        "    }\n"
        "    return (size_t)nframes * 4u;\n"
        "}\n\n"
        "static int32_t rnd_RenderFrame(struct IAudioRenderVdi *self, const int8_t *frame,",
        "hoa_convert_to_s16_stereo(",
        "audio_vdi_fmt_helper",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    hoa_pace_pcm(&r->nextDeadlineNs, &r->pacingActive, &r->paused,\n"
        "                 nframes, r->attrs.sampleRate, r->speed);\n"
        "    r->totalFrames += nframes;\n"
        "    *replyBytes = frameLen;\n"
        "    return HDF_SUCCESS;",
        "    hoa_warm_musl_tls_slot();\n"
        "    if (!r->hwStream && !r->hwOpenAttempted) {\n"
        "        struct audio_hw_device *adev = NULL;\n"
        "        pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "        adev = g_hw_adev;\n"
        "        if (adev || g_hw_init_done) {\n"
        "            r->hwOpenAttempted = true;\n"
        "        }\n"
        "        uint32_t handle = g_hw_stream_handle++;\n"
        "        pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "        if (adev && adev->open_output_stream) {\n"
        "            struct audio_config cfg;\n"
        "            memset(&cfg, 0, sizeof(cfg));\n"
        "            cfg.sample_rate = (r->attrs.sampleRate >= 8000u && r->attrs.sampleRate <= 192000u)\n"
        "                ? r->attrs.sampleRate : 48000u;\n"
        "            /* Always open SM8650 PAL speaker stream in proven 48kHz-class stereo S16_LE;\n"
        "             * Commercial OHOS primary_output feeds S32_LE (Q31), which ADSP speaker modules\n"
        "             * reject directly, so we convert S32/S24/FLOAT/MONO -> S16_LE stereo below. */\n"
        "            cfg.channel_mask = AUDIO_CHANNEL_OUT_STEREO;\n"
        "            cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n"
        "            struct audio_stream_out *out = NULL;\n"
        "            const audio_output_flags_t flagList[3] = {\n"
        "                AUDIO_OUTPUT_FLAG_PRIMARY,\n"
        "                AUDIO_OUTPUT_FLAG_NONE,\n"
        "                AUDIO_OUTPUT_FLAG_DEEP_BUFFER,\n"
        "            };\n"
        "            int rc = -1;\n"
        "            for (int fi = 0; fi < 3; ++fi) {\n"
        "                out = NULL;\n"
        "                rc = adev->open_output_stream(adev, (audio_io_handle_t)handle,\n"
        "                    AUDIO_DEVICE_OUT_SPEAKER, flagList[fi], &cfg, &out, \"\");\n"
        "                if (rc == 0 && out && out->write) break;\n"
        "            }\n"
        "            hoa_audio_log(\"open_output_stream(SPEAKER S16_LE)\", rc);\n"
        "            if (rc == 0 && out && out->write) {\n"
        "                r->hwStream = out;\n"
        "                if (out->set_volume) {\n"
        "                    float v = r->mute ? 0.0f : (r->volumeExplicit ? r->volume : 1.0f);\n"
        "                    r->hwHasVolume = (out->set_volume(out, v, v) == 0);\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    if (r->hwStream && r->hwStream->write && nframes > 0u) {\n"
        "        const void *outPtr = frame;\n"
        "        size_t outBytes = frameLen;\n"
        "        float effVol = r->mute ? 0.0f : (r->volumeExplicit ? r->volume : 1.0f);\n"
        "        float swGain = r->hwHasVolume ? 1.0f : effVol;\n"
        "        uint32_t inCh = (r->attrs.channelCount > 0u) ? r->attrs.channelCount : 2u;\n"
        "        bool needConv = (r->attrs.format != AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) ||\n"
        "                        (inCh != 2u) || (swGain < 0.999f);\n"
        "        if (needConv) {\n"
        "            size_t needBytes = (size_t)nframes * 4u;\n"
        "            if (r->scaleBufBytes < needBytes) {\n"
        "                int16_t *nb = (int16_t *)realloc(r->scaleBuf, needBytes);\n"
        "                if (nb) { r->scaleBuf = nb; r->scaleBufBytes = needBytes; }\n"
        "            }\n"
        "            if (r->scaleBuf && r->scaleBufBytes >= needBytes) {\n"
        "                outBytes = hoa_convert_to_s16_stereo(r->scaleBuf, frame, nframes,\n"
        "                                                     r->attrs.format, inCh, swGain);\n"
        "                outPtr = r->scaleBuf;\n"
        "            }\n"
        "        }\n"
        "        ssize_t written = r->hwStream->write(r->hwStream, outPtr, outBytes);\n"
        "        if (written > 0) {\n"
        "            uint64_t wf = (uint64_t)written / 4u;\n"
        "            if (wf > nframes) wf = nframes;\n"
        "            r->totalFrames += wf;\n"
        "            *replyBytes = (wf == nframes) ? (uint64_t)frameLen : (wf * fsz);\n"
        "            return HDF_SUCCESS;\n"
        "        }\n"
        "        if (!r->hwWriteErrLogged) {\n"
        "            r->hwWriteErrLogged = true;\n"
        "            hoa_audio_log(\"hwStream->write failed; pacing fallback\", (int)written);\n"
        "        }\n"
        "    }\n"
        "    hoa_pace_pcm(&r->nextDeadlineNs, &r->pacingActive, &r->paused,\n"
        "                 nframes, r->attrs.sampleRate, r->speed);\n"
        "    r->totalFrames += nframes;\n"
        "    *replyBytes = frameLen;\n"
        "    return HDF_SUCCESS;",
        "open_output_stream(SPEAKER S16_LE)",
        "audio_vdi_render_hw_write",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_Stop(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = false;\n"
        "    r->paused = false;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Pause(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = true;\n"
        "    r->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t rnd_Stop(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->started = false;\n"
        "    r->paused = false;\n"
        "    r->pacingActive = false;\n"
        "    if (r->hwStream && r->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)r->hwStream->common.standby(&r->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t rnd_Pause(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->paused = true;\n"
        "    r->pacingActive = false;\n"
        "    if (r->hwStream && r->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)r->hwStream->common.standby(&r->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "r->paused = true;\n    r->pacingActive = false;\n    if (r->hwStream && r->hwStream->common.standby)",
        "audio_vdi_render_hw_stop_pause_standby",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_SetMute(struct IAudioRenderVdi *self, bool mute)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->mute = mute;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t rnd_SetMute(struct IAudioRenderVdi *self, bool mute)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->mute = mute;\n"
        "    if (r->hwStream && r->hwStream->set_volume) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        float v = mute ? 0.0f : (r->volumeExplicit ? r->volume : 1.0f);\n"
        "        r->hwHasVolume = (r->hwStream->set_volume(r->hwStream, v, v) == 0);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "r->hwHasVolume = (r->hwStream->set_volume(r->hwStream, v, v) == 0);\n    }\n    return HDF_SUCCESS;\n}\n\nstatic int32_t rnd_GetMute",
        "audio_vdi_render_hw_mute",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_SetVolume(struct IAudioRenderVdi *self, float volume)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->volume = volume;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t rnd_SetVolume(struct IAudioRenderVdi *self, float volume)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->volume = volume;\n"
        "    r->volumeExplicit = true;\n"
        "    if (r->hwStream && r->hwStream->set_volume) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        float v = r->mute ? 0.0f : volume;\n"
        "        r->hwHasVolume = (r->hwStream->set_volume(r->hwStream, v, v) == 0);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "r->volumeExplicit = true;",
        "audio_vdi_render_hw_volume",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t rnd_TurnStandbyMode(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n"
        "}",
        "static int32_t rnd_TurnStandbyMode(struct IAudioRenderVdi *self)\n"
        "{\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)self;\n"
        "    if (!r) return HDF_ERR_INVALID_PARAM;\n"
        "    r->pacingActive = false;\n"
        "    if (r->hwStream && r->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)r->hwStream->common.standby(&r->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "rnd_TurnStandbyMode(struct IAudioRenderVdi *self)\n{\n    struct HoaRenderVdi *r",
        "audio_vdi_render_hw_standby",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t adp_DestroyRender(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render)\n"
        "{\n"
        "    if (!self || !render) return HDF_ERR_INVALID_PARAM;\n"
        "    free(render);\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t adp_DestroyRender(struct IAudioAdapterVdi *self, struct IAudioRenderVdi *render)\n"
        "{\n"
        "    if (!self || !render) return HDF_ERR_INVALID_PARAM;\n"
        "    struct HoaRenderVdi *r = (struct HoaRenderVdi *)render;\n"
        "    if (r->hwStream) {\n"
        "        struct audio_hw_device *adev = NULL;\n"
        "        pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "        adev = g_hw_adev;\n"
        "        pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "        if (adev && adev->close_output_stream) {\n"
        "            hoa_warm_musl_tls_slot();\n"
        "            adev->close_output_stream(adev, r->hwStream);\n"
        "        }\n"
        "        r->hwStream = NULL;\n"
        "    }\n"
        "    free(r->scaleBuf);\n"
        "    free(r);\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "adev->close_output_stream(adev, r->hwStream);",
        "audio_vdi_destroy_hw_stream",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive; /* capture */\n"
        "};\n"
        "\n"
        "static int32_t cap_CaptureFrame",
        "    int64_t nextDeadlineNs;\n"
        "    bool pacingActive; /* capture */\n"
        "    struct audio_stream_in *hwStream;\n"
        "    bool hwOpenAttempted;\n"
        "    bool hwReadErrLogged;\n"
        "    uint32_t hwRate;\n"
        "    uint32_t hwChannels;\n"
        "    uint8_t *hwBuf;\n"
        "    size_t hwBufBytes;\n"
        "};\n"
        "\n"
        "static uint32_t hoa_calc_capture_bufsize(const struct AudioSampleAttributesVdi *attrs)\n"
        "{\n"
        "    uint32_t rate = (attrs && attrs->sampleRate >= 8000u && attrs->sampleRate <= 192000u)\n"
        "        ? attrs->sampleRate : 48000u;\n"
        "    uint64_t fsz = attrs ? calc_frame_size(attrs) : 4u;\n"
        "    if (fsz == 0u) fsz = 4u;\n"
        "    uint64_t bsz = ((uint64_t)rate / 50u) * fsz;\n"
        "    if (bsz < 640u) bsz = 640u;\n"
        "    if (bsz > 16384u) bsz = 16384u;\n"
        "    return (uint32_t)bsz;\n"
        "}\n"
        "\n"
        "static void hoa_capture_close_hw(struct HoaCaptureVdi *c)\n"
        "{\n"
        "    if (!c || !c->hwStream) return;\n"
        "    struct audio_hw_device *adev = NULL;\n"
        "    pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "    adev = g_hw_adev;\n"
        "    pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "    if (adev && adev->close_input_stream) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        adev->close_input_stream(adev, c->hwStream);\n"
        "    }\n"
        "    c->hwStream = NULL;\n"
        "}\n"
        "\n"
        "static void hoa_capture_open_hw_if_needed(struct HoaCaptureVdi *c)\n"
        "{\n"
        "    if (!c || c->hwStream || c->hwOpenAttempted) return;\n"
        "    struct audio_hw_device *adev = NULL;\n"
        "    pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "    adev = g_hw_adev;\n"
        "    if (adev || g_hw_init_done) {\n"
        "        c->hwOpenAttempted = true;\n"
        "    }\n"
        "    uint32_t handle = g_hw_stream_handle++;\n"
        "    pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "    if (!adev || !adev->open_input_stream) return;\n"
        "\n"
        "    uint32_t reqRate = (c->attrs.sampleRate == 16000u) ? 16000u : 48000u;\n"
        "    uint32_t reqCh = (c->attrs.channelCount == 1u) ? 1u : 2u;\n"
        "    struct audio_config cfg;\n"
        "    memset(&cfg, 0, sizeof(cfg));\n"
        "    cfg.sample_rate = reqRate;\n"
        "    cfg.channel_mask = (reqCh == 1u) ? AUDIO_CHANNEL_IN_MONO : AUDIO_CHANNEL_IN_STEREO;\n"
        "    cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n"
        "\n"
        "    struct audio_stream_in *in = NULL;\n"
        "    int rc = adev->open_input_stream(adev, (audio_io_handle_t)handle,\n"
        "        AUDIO_DEVICE_IN_BUILTIN_MIC, &cfg, &in, AUDIO_INPUT_FLAG_NONE, \"\", AUDIO_SOURCE_MIC);\n"
        "    if (rc != 0 || !in || !in->read) {\n"
        "        /* Fallback to proven 48kHz stereo S16_LE handset-mic config if PAL rejects rate/ch */\n"
        "        memset(&cfg, 0, sizeof(cfg));\n"
        "        cfg.sample_rate = 48000u;\n"
        "        cfg.channel_mask = AUDIO_CHANNEL_IN_STEREO;\n"
        "        cfg.format = AUDIO_FORMAT_PCM_16_BIT;\n"
        "        in = NULL;\n"
        "        pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "        handle = g_hw_stream_handle++;\n"
        "        pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "        rc = adev->open_input_stream(adev, (audio_io_handle_t)handle,\n"
        "            AUDIO_DEVICE_IN_BUILTIN_MIC, &cfg, &in, AUDIO_INPUT_FLAG_NONE, \"\", AUDIO_SOURCE_MIC);\n"
        "    }\n"
        "    hoa_audio_log(\"open_input_stream(BUILTIN_MIC S16_LE)\", rc);\n"
        "    if (rc == 0 && in && in->read) {\n"
        "        uint32_t arate = in->common.get_sample_rate ? in->common.get_sample_rate(&in->common) : cfg.sample_rate;\n"
        "        audio_channel_mask_t ach = in->common.get_channels ? in->common.get_channels(&in->common) : cfg.channel_mask;\n"
        "        c->hwRate = (arate >= 8000u && arate <= 192000u) ? arate : 48000u;\n"
        "        c->hwChannels = (ach == AUDIO_CHANNEL_IN_MONO) ? 1u : 2u;\n"
        "        c->hwStream = in;\n"
        "    }\n"
        "}\n"
        "\n"
        "static void hoa_capture_convert_from_s16(void *dst, enum AudioFormatVdi outFmt,\n"
        "                                         uint32_t outCh, uint32_t outRate, uint64_t outFrames,\n"
        "                                         const int16_t *src, uint32_t inCh, uint32_t inRate,\n"
        "                                         uint64_t inFrames)\n"
        "{\n"
        "    if (outCh == 0u) outCh = 2u;\n"
        "    if (inCh == 0u) inCh = 2u;\n"
        "    if (inFrames == 0u) return;\n"
        "    for (uint64_t f = 0; f < outFrames; ++f) {\n"
        "        int16_t sL, sR;\n"
        "        if (inRate == outRate) {\n"
        "            uint64_t sf = (f < inFrames) ? f : (inFrames - 1u);\n"
        "            const int16_t *sp = src + sf * inCh;\n"
        "            sL = sp[0];\n"
        "            sR = (inCh >= 2u) ? sp[1] : sL;\n"
        "        } else {\n"
        "            uint64_t pos256 = (f * (uint64_t)inRate * 256u) / (uint64_t)outRate;\n"
        "            uint64_t sf0 = pos256 >> 8;\n"
        "            int32_t frac = (int32_t)(pos256 & 0xFFu);\n"
        "            if (sf0 >= inFrames) sf0 = inFrames - 1u;\n"
        "            uint64_t sf1 = (sf0 + 1u < inFrames) ? (sf0 + 1u) : sf0;\n"
        "            const int16_t *p0 = src + sf0 * inCh;\n"
        "            const int16_t *p1 = src + sf1 * inCh;\n"
        "            sL = (int16_t)((int32_t)p0[0] + ((((int32_t)p1[0] - (int32_t)p0[0]) * frac) >> 8));\n"
        "            if (inCh >= 2u) {\n"
        "                sR = (int16_t)((int32_t)p0[1] + ((((int32_t)p1[1] - (int32_t)p0[1]) * frac) >> 8));\n"
        "            } else {\n"
        "                sR = sL;\n"
        "            }\n"
        "        }\n"
        "        int16_t sM = (inCh >= 2u) ? (int16_t)(((int32_t)sL + (int32_t)sR) / 2) : sL;\n"
        "        for (uint32_t ch = 0; ch < outCh; ++ch) {\n"
        "            int16_t v = (outCh == 1u) ? sM : ((ch & 1u) == 0u ? sL : sR);\n"
        "            uint64_t idx = f * outCh + ch;\n"
        "            if (outFmt == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT) {\n"
        "                ((int16_t *)dst)[idx] = v;\n"
        "            } else if (outFmt == AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT) {\n"
        "                ((int32_t *)dst)[idx] = ((int32_t)v) << 16;\n"
        "            } else if (outFmt == AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT) {\n"
        "                uint8_t *dp = (uint8_t *)dst + idx * 3u;\n"
        "                dp[0] = 0u;\n"
        "                dp[1] = (uint8_t)((uint16_t)v & 0xFFu);\n"
        "                dp[2] = (uint8_t)(((uint16_t)v >> 8) & 0xFFu);\n"
        "            } else if (outFmt == AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT) {\n"
        "                ((float *)dst)[idx] = (float)v / 32768.0f;\n"
        "            } else if (outFmt == AUDIO_VDI_FORMAT_TYPE_PCM_8_BIT) {\n"
        "                ((uint8_t *)dst)[idx] = (uint8_t)((v >> 8) + 128);\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "static int32_t hoa_capture_read_frame(struct HoaCaptureVdi *c, int8_t *frame,\n"
        "                                      uint32_t reqBytes, uint64_t *outReplyBytes)\n"
        "{\n"
        "    uint64_t fsz = calc_frame_size(&c->attrs);\n"
        "    uint64_t nframes = (fsz > 0u) ? ((uint64_t)reqBytes / fsz) : 0u;\n"
        "    hoa_warm_musl_tls_slot();\n"
        "    hoa_capture_open_hw_if_needed(c);\n"
        "    if (c->hwStream && c->hwStream->read && nframes > 0u) {\n"
        "        uint32_t outRate = (c->attrs.sampleRate >= 8000u && c->attrs.sampleRate <= 192000u)\n"
        "            ? c->attrs.sampleRate : 48000u;\n"
        "        uint32_t outCh = (c->attrs.channelCount > 0u) ? c->attrs.channelCount : 2u;\n"
        "        bool directMatch = (c->hwRate == outRate) && (c->hwChannels == outCh) &&\n"
        "                           (c->attrs.format == AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT);\n"
        "        if (directMatch) {\n"
        "            ssize_t got = c->hwStream->read(c->hwStream, frame, reqBytes);\n"
        "            if (got > 0) {\n"
        "                if (c->mute || g_hw_mic_mute) {\n"
        "                    memset(frame, 0, (size_t)got);\n"
        "                }\n"
        "                c->totalFrames += (fsz > 0u) ? ((uint64_t)got / fsz) : 0u;\n"
        "                *outReplyBytes = (uint64_t)got;\n"
        "                return HDF_SUCCESS;\n"
        "            }\n"
        "            if (!c->hwReadErrLogged) {\n"
        "                c->hwReadErrLogged = true;\n"
        "                hoa_audio_log(\"hwStream->read(direct) failed; pacing fallback\", (int)got);\n"
        "            }\n"
        "        } else {\n"
        "            uint64_t hwFrames = (nframes * (uint64_t)c->hwRate + (uint64_t)(outRate / 2u)) / (uint64_t)outRate;\n"
        "            if (hwFrames == 0u) hwFrames = 1u;\n"
        "            size_t hwBytes = (size_t)hwFrames * (size_t)c->hwChannels * sizeof(int16_t);\n"
        "            if (c->hwBufBytes < hwBytes) {\n"
        "                uint8_t *nb = (uint8_t *)realloc(c->hwBuf, hwBytes);\n"
        "                if (nb) { c->hwBuf = nb; c->hwBufBytes = hwBytes; }\n"
        "            }\n"
        "            if (c->hwBuf && c->hwBufBytes >= hwBytes) {\n"
        "                ssize_t got = c->hwStream->read(c->hwStream, c->hwBuf, hwBytes);\n"
        "                if (got > 0) {\n"
        "                    uint64_t gotHwFrames = (uint64_t)got / ((uint64_t)c->hwChannels * sizeof(int16_t));\n"
        "                    if (c->mute || g_hw_mic_mute) {\n"
        "                        memset(frame, 0, (size_t)(nframes * fsz));\n"
        "                    } else {\n"
        "                        hoa_capture_convert_from_s16(frame, c->attrs.format, outCh, outRate, nframes,\n"
        "                                                     (const int16_t *)c->hwBuf, c->hwChannels,\n"
        "                                                     c->hwRate, gotHwFrames);\n"
        "                    }\n"
        "                    c->totalFrames += nframes;\n"
        "                    *outReplyBytes = nframes * fsz;\n"
        "                    return HDF_SUCCESS;\n"
        "                }\n"
        "                if (!c->hwReadErrLogged) {\n"
        "                    c->hwReadErrLogged = true;\n"
        "                    hoa_audio_log(\"hwStream->read(conv) failed; pacing fallback\", (int)got);\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    if (reqBytes > 0u) memset(frame, 0, reqBytes);\n"
        "    hoa_pace_pcm(&c->nextDeadlineNs, &c->pacingActive, &c->paused,\n"
        "                 nframes, c->attrs.sampleRate, 1.0f);\n"
        "    c->totalFrames += nframes;\n"
        "    *outReplyBytes = reqBytes;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_CaptureFrame",
        "struct audio_stream_in *hwStream;",
        "audio_vdi_capture_hw_fields_and_helpers",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    uint32_t n = *frameLen;\n"
        "    if (n > 0) memset(frame, 0, n);\n"
        "    uint64_t fsz = calc_frame_size(&c->attrs);\n"
        "    uint64_t nframes = (fsz > 0) ? (n / fsz) : 0;\n"
        "    hoa_pace_pcm(&c->nextDeadlineNs, &c->pacingActive, &c->paused,\n"
        "                 nframes, c->attrs.sampleRate, 1.0f);\n"
        "    c->totalFrames += nframes;\n"
        "    *replyBytes = n;\n"
        "    return HDF_SUCCESS;",
        "    return hoa_capture_read_frame(c, frame, *frameLen, replyBytes);",
        "return hoa_capture_read_frame(c, frame, *frameLen, replyBytes);",
        "audio_vdi_capture_hw_read",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t cap_CaptureFrameEc(struct IAudioCaptureVdi *self,\n"
        "                                  struct AudioCaptureFrameInfoVdi *info)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c || !info) return HDF_ERR_INVALID_PARAM;\n"
        "    if (info->frame && info->frameLen > 0) memset(info->frame, 0, info->frameLen);\n"
        "    if (info->frameEc && info->frameEcLen > 0) memset(info->frameEc, 0, info->frameEcLen);\n"
        "    info->replyBytes = info->frameLen;\n"
        "    info->replyBytesEc = info->frameEcLen;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t cap_CaptureFrameEc(struct IAudioCaptureVdi *self,\n"
        "                                  struct AudioCaptureFrameInfoVdi *info)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c || !info) return HDF_ERR_INVALID_PARAM;\n"
        "    int32_t rc = HDF_SUCCESS;\n"
        "    if (info->frame && info->frameLen > 0u) {\n"
        "        rc = hoa_capture_read_frame(c, info->frame, info->frameLen, &info->replyBytes);\n"
        "    } else {\n"
        "        info->replyBytes = 0u;\n"
        "    }\n"
        "    if (info->frameEc && info->frameEcLen > 0u) {\n"
        "        memset(info->frameEc, 0, info->frameEcLen);\n"
        "    }\n"
        "    info->replyBytesEc = info->frameEcLen;\n"
        "    return rc;\n"
        "}",
        "hoa_capture_read_frame(c, info->frame, info->frameLen, &info->replyBytes);",
        "audio_vdi_capture_ec_hw_read",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t cap_SetSampleAttributes(struct IAudioCaptureVdi *self,\n"
        "                                       const struct AudioSampleAttributesVdi *attrs)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c || !attrs) return HDF_ERR_INVALID_PARAM;\n"
        "    c->attrs = *attrs;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t cap_SetSampleAttributes(struct IAudioCaptureVdi *self,\n"
        "                                       const struct AudioSampleAttributesVdi *attrs)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c || !attrs) return HDF_ERR_INVALID_PARAM;\n"
        "    bool changed = (c->attrs.sampleRate != attrs->sampleRate) ||\n"
        "                   (c->attrs.channelCount != attrs->channelCount);\n"
        "    c->attrs = *attrs;\n"
        "    c->bufferSize = hoa_calc_capture_bufsize(&c->attrs);\n"
        "    if (changed && c->hwStream) {\n"
        "        hoa_capture_close_hw(c);\n"
        "        c->hwOpenAttempted = false;\n"
        "        c->hwReadErrLogged = false;\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "c->bufferSize = hoa_calc_capture_bufsize(&c->attrs);",
        "audio_vdi_capture_hw_set_attrs",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t cap_Start(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->started = true;\n"
        "    c->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Stop(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->started = false;\n"
        "    c->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Pause(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->paused = true;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Resume(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->paused = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Flush(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n"
        "}\n"
        "\n"
        "static int32_t cap_TurnStandbyMode(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    return self ? HDF_SUCCESS : HDF_ERR_INVALID_PARAM;\n"
        "}",
        "static int32_t cap_Start(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->started = true;\n"
        "    c->paused = false;\n"
        "    c->pacingActive = false;\n"
        "    c->hwReadErrLogged = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Stop(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->started = false;\n"
        "    c->paused = false;\n"
        "    c->pacingActive = false;\n"
        "    if (c->hwStream && c->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)c->hwStream->common.standby(&c->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Pause(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->paused = true;\n"
        "    c->pacingActive = false;\n"
        "    if (c->hwStream && c->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)c->hwStream->common.standby(&c->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Resume(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->paused = false;\n"
        "    c->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_Flush(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->pacingActive = false;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t cap_TurnStandbyMode(struct IAudioCaptureVdi *self)\n"
        "{\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)self;\n"
        "    if (!c) return HDF_ERR_INVALID_PARAM;\n"
        "    c->pacingActive = false;\n"
        "    if (c->hwStream && c->hwStream->common.standby) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)c->hwStream->common.standby(&c->hwStream->common);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "c->hwStream->common.standby(&c->hwStream->common);",
        "audio_vdi_capture_hw_lifecycle",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    c->volume = 0.5f;\n"
        "    c->gain = 1.0f;\n"
        "    c->bufferSize = 7680;\n"
        "    *capture = &c->vtable;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t adp_DestroyCapture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *capture)\n"
        "{\n"
        "    if (!self || !capture) return HDF_ERR_INVALID_PARAM;\n"
        "    free(capture);\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "    c->volume = 1.0f;\n"
        "    c->gain = 1.0f;\n"
        "    c->bufferSize = hoa_calc_capture_bufsize(&c->attrs);\n"
        "    *capture = &c->vtable;\n"
        "    return HDF_SUCCESS;\n"
        "}\n"
        "\n"
        "static int32_t adp_DestroyCapture(struct IAudioAdapterVdi *self, struct IAudioCaptureVdi *capture)\n"
        "{\n"
        "    if (!self || !capture) return HDF_ERR_INVALID_PARAM;\n"
        "    struct HoaCaptureVdi *c = (struct HoaCaptureVdi *)capture;\n"
        "    hoa_capture_close_hw(c);\n"
        "    free(c->hwBuf);\n"
        "    free(c);\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "hoa_capture_close_hw(c);\n    free(c->hwBuf);",
        "audio_vdi_create_destroy_capture_hw",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "static int32_t adp_SetMicMute(struct IAudioAdapterVdi *self, bool mute)\n"
        "{\n"
        "    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n"
        "    if (!a) return HDF_ERR_INVALID_PARAM;\n"
        "    a->micMute = mute;\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "static int32_t adp_SetMicMute(struct IAudioAdapterVdi *self, bool mute)\n"
        "{\n"
        "    struct HoaAdapterVdi *a = (struct HoaAdapterVdi *)self;\n"
        "    if (!a) return HDF_ERR_INVALID_PARAM;\n"
        "    a->micMute = mute;\n"
        "    g_hw_mic_mute = mute;\n"
        "    struct audio_hw_device *adev = NULL;\n"
        "    pthread_mutex_lock(&g_hw_audio_mtx);\n"
        "    adev = g_hw_adev;\n"
        "    pthread_mutex_unlock(&g_hw_audio_mtx);\n"
        "    if (adev && adev->set_mic_mute) {\n"
        "        hoa_warm_musl_tls_slot();\n"
        "        (void)adev->set_mic_mute(adev, mute);\n"
        "    }\n"
        "    return HDF_SUCCESS;\n"
        "}",
        "g_hw_mic_mute = mute;",
        "audio_vdi_adapter_hw_mic_mute",
    )
    statuses.append(st)

    src, st = _apply_step(
        src,
        "    a->nextRouteHandle = 1;\n"
        "    *adapter = &a->vtable;\n"
        "    return HDF_SUCCESS;",
        "    a->nextRouteHandle = 1;\n"
        "    hoa_start_hw_audio_init_once();\n"
        "    *adapter = &a->vtable;\n"
        "    return HDF_SUCCESS;",
        "hoa_start_hw_audio_init_once();",
        "audio_vdi_mgr_start_hw_init",
    )
    statuses.append(st)

    return src, statuses


PATCH_TARGETS = {
    "display": patch_hybris_display_hmos6_source,
    "layer": patch_hybris_layer_hmos6_source,
    "composer_vdi": patch_hybris_composer_vdi_hmos6_source,
    "buffer_vdi": patch_hybris_buffer_vdi_hmos6_source,
    "ohos_window": patch_ohos_window_hmos6_source,
    "hooks": patch_hooks_hmos6_source,
    "audio_vdi": patch_audio_primary_vdi_pacing_source,
    "audio_vdi_hybris": patch_audio_primary_vdi_hybris_source,
}


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch SM8650 Oniro/HMOS6 HAL sources for Commercial HarmonyOS 6.")
    ap.add_argument("input", type=Path, help="Input source file path")
    ap.add_argument("-o", "--output", type=Path, help="Output patched source path (default: in-place)")
    ap.add_argument("--target", choices=sorted(PATCH_TARGETS), default="display", help="Patcher target")
    ap.add_argument("--check", action="store_true", help="Verify patches apply cleanly without writing")
    args = ap.parse_args()

    src = args.input.read_text(encoding="utf-8")
    patched, statuses = PATCH_TARGETS[args.target](src)
    for st in statuses:
        print(st)
    if not args.check:
        out_path = args.output or args.input
        out_path.write_text(patched, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
