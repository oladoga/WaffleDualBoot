// SPDX-License-Identifier: Apache-2.0
import fs from '@ohos.file.fs';
import power from '@ohos.power';
import { BootTarget, OneShotRecord, formatOneShotToken, parseOneShotToken } from './OneShotToken';

export interface SwitchStatus {
  dirReady: boolean;
  pending: OneShotRecord | null;
  errorMessage: string;
}

export interface SwitchActionResult {
  armed: boolean;
  rebooted: boolean;
  message: string;
}

const SWITCH_DIR = '/data/vendor/harmonyboot';
const TOKEN_PATH = `${SWITCH_DIR}/next_boot`;

export class SwitchBridge {
  static queryStatus(): SwitchStatus {
    try {
      const dirExists = fs.accessSync(SWITCH_DIR);
      if (!dirExists) {
        return {
          dirReady: false,
          pending: null,
          errorMessage: `目录不存在或无权限: ${SWITCH_DIR}`,
        };
      }
      if (!fs.accessSync(TOKEN_PATH)) {
        return { dirReady: true, pending: null, errorMessage: '' };
      }
      const stat = fs.statSync(TOKEN_PATH);
      if (stat.size <= 0 || stat.size > 256) {
        return { dirReady: true, pending: null, errorMessage: '检测到异常令牌文件，将在下次启动自动清理' };
      }
      const raw = fs.readTextSync(TOKEN_PATH);
      const rec = parseOneShotToken(raw);
      return {
        dirReady: true,
        pending: rec,
        errorMessage: rec === null ? '令牌 CRC 校验失败，将在下次启动自动清理' : '',
      };
    } catch (err) {
      return {
        dirReady: false,
        pending: null,
        errorMessage: `无法访问 ${SWITCH_DIR}: ${String(err)}`,
      };
    }
  }

  static armTarget(target: BootTarget, rebootNow: boolean): SwitchActionResult {
    const payload = formatOneShotToken(target, 'harmony');
    const tmpPath = `${SWITCH_DIR}/.next_boot.tmp.${Date.now()}`;
    try {
      const file = fs.openSync(tmpPath, fs.OpenMode.CREATE | fs.OpenMode.WRITE_ONLY | fs.OpenMode.TRUNC);
      try {
        fs.writeSync(file.fd, payload);
        fs.fsyncSync(file.fd);
      } finally {
        fs.closeSync(file);
      }
      fs.renameSync(tmpPath, TOKEN_PATH);
    } catch (err) {
      try {
        if (fs.accessSync(tmpPath)) {
          fs.unlinkSync(tmpPath);
        }
      } catch (_) {
        // ignore cleanup error
      }
      return {
        armed: false,
        rebooted: false,
        message: `写入切换令牌失败: ${String(err)}`,
      };
    }

    if (!rebootNow) {
      return {
        armed: true,
        rebooted: false,
        message: `已预约下次重启进入 ${target}`,
      };
    }

    try {
      power.reboot(`harmonyboot_${target}`);
      return {
        armed: true,
        rebooted: true,
        message: `正在重启进入 ${target}…`,
      };
    } catch (err) {
      return {
        armed: true,
        rebooted: false,
        message: `已写入一次性切换令牌（目标: ${target}）。因应用未获系统级 REBOOT 签名权限，请长按电源键点击“重启”即可直接进入目标系统。`,
      };
    }
  }

  static clearPending(): SwitchActionResult {
    try {
      if (fs.accessSync(TOKEN_PATH)) {
        fs.unlinkSync(TOKEN_PATH);
      }
      return { armed: false, rebooted: false, message: '已取消待切换预约' };
    } catch (err) {
      return { armed: false, rebooted: false, message: `清除失败: ${String(err)}` };
    }
  }
}
