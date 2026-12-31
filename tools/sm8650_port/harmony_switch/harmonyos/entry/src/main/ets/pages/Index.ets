// SPDX-License-Identifier: Apache-2.0
import { BootTarget } from '../common/OneShotToken';
import { SwitchBridge, SwitchStatus } from '../common/SwitchBridge';

@Entry
@Component
struct Index {
  @State status: SwitchStatus = { dirReady: false, pending: null, errorMessage: '检测中…' };
  @State feedback: string = '';

  aboutToAppear(): void {
    this.refresh();
  }

  private refresh(): void {
    this.status = SwitchBridge.queryStatus();
  }

  private targetLabel(target: BootTarget): string {
    if (target === 'android') {
      return 'Android 16';
    }
    if (target === 'harmony') {
      return 'HarmonyOS 7';
    }
    return 'HarmonyBoot 菜单';
  }

  private requestSwitch(target: BootTarget): void {
    AlertDialog.show({
      title: `切换至 ${this.targetLabel(target)}`,
      message: '将在 /data/vendor/harmonyboot/next_boot 写入一次性 CRC32 令牌并重启。启动器在交接前自动清除令牌，绝不修改 boot_b 或 Android 分区。',
      primaryButton: {
        value: '取消',
        action: () => {}
      },
      secondaryButton: {
        value: '确认切换',
        fontColor: '#63A4FF',
        action: () => {
          const res = SwitchBridge.armTarget(target, true);
          this.feedback = res.message;
          this.refresh();
        }
      }
    });
  }

  build() {
    Scroll() {
      Column({ space: 16 }) {
        Column({ space: 4 }) {
          Text('HarmonySwitch')
            .fontSize(28)
            .fontWeight(FontWeight.Bold)
            .fontColor('#FFFFFF')
          Text('HarmonyBoot v43r12 · 双系统单次切换器')
            .fontSize(13)
            .fontColor('#8E96A4')
        }
        .alignItems(HorizontalAlign.Start)
        .width('100%')

        Column({ space: 10 }) {
          Text('当前运行系统')
            .fontSize(12)
            .fontColor('#7D89A0')
          Text(this.status.dirReady
            ? 'HarmonyOS 7 · hmos_data 已就绪 (Enforcing)'
            : 'HarmonyOS 7 · 切换目录未就绪')
            .fontSize(15)
            .fontColor('#F0F4FA')

          Text('下一次启动目标')
            .fontSize(12)
            .fontColor('#7D89A0')
            .margin({ top: 6 })
          Text(this.status.pending !== null
            ? `已预约进入 ${this.targetLabel(this.status.pending.target)} (来源: ${this.status.pending.origin})`
            : '无预约（正常重启默认 5 秒进入 Android 16）')
            .fontSize(15)
            .fontColor('#63A4FF')

          if (this.status.errorMessage.length > 0) {
            Text(this.status.errorMessage)
              .fontSize(12)
              .fontColor('#FFB4C0')
          }
          if (this.feedback.length > 0) {
            Text(this.feedback)
              .fontSize(12)
              .fontColor('#8CE99A')
          }
        }
        .alignItems(HorizontalAlign.Start)
        .width('100%')
        .padding(18)
        .backgroundColor('#11141B')
        .borderRadius(14)

        Button('切换回 Android 16')
          .width('100%')
          .height(54)
          .fontSize(16)
          .fontColor('#FFFFFF')
          .backgroundColor('#1E6BF1')
          .borderRadius(12)
          .onClick(() => this.requestSwitch('android'))

        Button('重启进入 HarmonyOS 7')
          .width('100%')
          .height(48)
          .fontSize(15)
          .fontColor('#E2E8F0')
          .backgroundColor('#1C2230')
          .borderRadius(12)
          .onClick(() => this.requestSwitch('harmony'))

        Button('重启进入 HarmonyBoot 菜单')
          .width('100%')
          .height(48)
          .fontSize(15)
          .fontColor('#E2E8F0')
          .backgroundColor('#1C2230')
          .borderRadius(12)
          .onClick(() => this.requestSwitch('menu'))

        if (this.status.pending !== null) {
          Button('取消已预约切换')
            .width('100%')
            .height(44)
            .fontSize(14)
            .fontColor('#FFB4C0')
            .backgroundColor('#3A1D24')
            .borderRadius(12)
            .onClick(() => {
              const res = SwitchBridge.clearPending();
              this.feedback = res.message;
              this.refresh();
            })
        }

        Button('刷新状态')
          .width('100%')
          .height(42)
          .fontSize(14)
          .fontColor('#9AA4B5')
          .backgroundColor('#141820')
          .borderRadius(12)
          .onClick(() => this.refresh())

        Text('安全边界：仅写入 /data/vendor/harmonyboot/next_boot（带 CRC32 校验，启动前即消费清除），绝不刷写 boot_b、misc 或 Android 用户数据。')
          .fontSize(12)
          .fontColor('#667084')
          .width('100%')
      }
      .padding(24)
      .width('100%')
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#000000')
  }
}
