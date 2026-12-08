# X60-TempRoot-Tool

vivo X60（V2046A / PD2046 / Exynos 1080 / Android 13）的**临时 ROOT** 工具：GhostLock 任意写原语提权 + KernelSU-Next（LKM 模式），**不刷 boot、不碰分区**，重启即失效。

> 当前版本：**2.9.6**

- 内核：`5.4.210-android11-2-ga33ed033e3ff`（KASLR=0）
- Bootloader：锁定，不改动
- 权限：先拿 `uid=0`，再 `insmod kernelsu.ko` 获得 KernelSU 管理器界面

## 下载

| 仓库内文件 | Release 资产名 | 用途 | 大小 |
|---|---|---|---|
| `X60一键ROOT_2.9.6.apk` | `X60-OneClick-Root_2.9.6.apk` | 手机端一键工具（①装管理器 → ②部署 → ③开始ROOT，成功后跳管理器；右上角「赞助与支持」入口含支付宝赞助二维码） | 约 25 MB |
| `X60_临时ROOT完整包.zip` | `X60-TempRoot-FullPack.zip` | 电脑端适配包：`kernelsu.ko`、`ksud`、`leakself`、`twsh8` 系列、`doroot.sh`、`ksu_on.sh`、`open_manager.sh`、`ksu_on.bat`、`meta/`（Module.symvers、kallsyms、config）与技术文档 | 约 25 MB |

两个文件既在仓库根目录，也在 **Releases**（`v2.9.6`）里；点右侧 Releases 直接下载。

## 手机端三步

1. **安装管理器**：把内嵌的 KernelSU-Next APK 交给系统安装器（包名 `com.rifsxd.ksunext`）。
2. **部署文件**：把 exploit / LKM / 脚本写入 `/data/local/tmp`（`.part` 原子替换，运行中的二进制也能覆盖）。
3. **开始 ROOT**：切 Permissive → `leakself` 泄漏自身 task → 换 `init_cred` → `insmod kernelsu.ko` → 自动跳转管理器。

前提：Shizuku 已启动并把权限授予本应用（包名 `com.doubao.x60tool`）。

## 电脑端

解压 `X60_临时ROOT完整包.zip`，Windows 直接跑 `tools\ksu_on.bat`（内部 `adb push` → 执行 `scripts/ksu_on.sh` → 唤醒屏幕 → `am start` 管理器）。

## 已验证

- `insmod` 返回 0，`dmesg` 打印 `X60HELLO: loaded, sizeof(task_struct)=4096 cred_off=1920 comm_off=1936 sizeof(cred)=176`
- vermagic 与设备一致，`module_layout` CRC `0x2ff52885` 对齐
- 管理器：工作中 / LKM (GK1) / 越狱模式 / v3.4.2 (33355-5) / Kprobes / 超级用户 1
- `su -c id` → `uid=0(root) gid=0(root) context=u:r:ksu:s0`
- 冷启动全流程（重启 → 拉起 Shizuku → 部署 → 一键 ROOT）实测通过
- 2.9.5 修复：ROOT 已成功但 APP 误报失败（改为抓取脚本内 `su -c id` / `ksu_on.sh` 的 `uid=0`，再探测 `su` 与 `/data/adb/ksu/bin/su`）
- 2.9.5 修复：启动闪退（补齐 Shizuku `IShizukuApplication` AIDL 依赖）

## 鸣谢

本项目在适配 KernelSU-Next（LKM 模式）时参考了以下公开项目与资料，在此致谢：

- [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next)：KernelSU 内核模块、管理器与 LKM 方案。
- [KearChen/xper5-so53b-docomo-root](https://github.com/KearChen/xper5-so53b-docomo-root)：5.4.210 内核机型的 ROOT / KSU 适配思路参考。
- GhostLock 与临时 ROOT 相关公开研究：任意写原语、cred 替换与提权链路的思路来源。

以上项目仅作思路与技术参考，本仓库针对 vivo X60（Exynos 1080 / 5.4.210）做了单独适配。

## 注意

- **不要 `rmmod kernelsu`**：会立刻 panic，换版本只能整机重启。
- 每次重启都要重跑，且 `doroot` 必须是该 boot 的第一次执行（假锁槽每 boot 只有 14 个）。

## 免责声明

本项目仅面向机主本人持有的设备，用于学习、调试与备份，不提供任何形式的可用性或稳定性保证。

ROOT、加载内核模块、切换 SELinux、重启设备等操作均有风险，可能导致**设备变砖、无法开机、数据丢失、硬件损坏、保修失效**，甚至需要清空数据或送修。

不同机型、系统版本、内核版本和安全补丁都可能造成结果不一致。请先备份重要数据，并确认自己能承担后果；使用本项目即视为同意自行承担全部风险，作者不承担任何直接或间接责任。

技术细节见仓库内 `X60_Root完整技术文档.md`。
