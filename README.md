# X60-TempRoot-Tool

vivo X60（V2046A / PD2046 / Exynos 1080 / Android 13）的**临时 ROOT** 工具：GhostLock 任意写原语提权 + KernelSU-Next（LKM 模式），**不刷 boot、不碰分区**，重启即失效。

> 当前版本：**2.9.6**

- 内核：`5.4.210-android11-2-ga33ed033e3ff`（KASLR=0）
- Bootloader：锁定，不改动
- 权限：先拿 `uid=0`，再 `insmod kernelsu.ko` 获得 KernelSU 管理器界面

## 下载

| 仓库内文件 | Release 资产名 | 用途 | 大小 |
|---|---|---|---|
| `X60一键ROOT_2.9.6.apk` | `X60-OneClick-Root_2.9.6.apk` | 手机端一键工具（①装管理器 → ②部署 → ③开始ROOT，成功后跳管理器；右上角「赞助与支持」入口含赞助二维码） | 约 25 MB |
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

## 技术文档摘要

下面把 `X60_Root完整技术文档.md` 的主要内容摆出来；完整寄存器、日志和崩溃现场见原文。

### 1. 设备与内核基线

| 项 | 值 |
|---|---|
| 机型 | vivo X60 / V2046A / PD2046（Exynos 1080，S5E9815） |
| 系统 | Android 13（SDK 33），build `PD2046_A_7.7.24` |
| 内核 | `5.4.210-android11-2-ga33ed033e3ff`，2025-09-29 编译 |
| 编译器 | clang 12.0.5 + LLD 12.0.5 |
| KASLR | 关闭（`nokaslr`），内核基址固定 `_text = 0xffffffc010080000` |
| bootloader | 锁定，禁止改 boot / 刷镜像 |

因为不能改 boot，只能走**内存型 LKM**：GhostLock 先拿临时 `uid=0`，再 `insmod kernelsu.ko`；所有改动都在内核内存里，重启即失效。

### 2. 漏洞与攻击链

文档记录的入口是 `kernel/locking/rt_mutex.c` 中 `remove_waiter()` 的悬空指针问题（CVE-2026-43499）：错误地清空 `current->pi_blocked_on`，而不是 `waiter->task->pi_blocked_on`。waiter 所在线程结束后，`pi_blocked_on` 仍指向已回收的内核栈。

悬空 waiter 地址满足：

```
dangling_waiter = *(victim_task + 0x68) + 0x3BE8
```

`task->stack` 在 `+0x68`，`THREAD_SIZE = 0x4000`，waiter 在栈上的位置固定为 `+0x3BE8`，所以低 12 位恒为 `0xbe8`。

整体链路：

```
选择假锁槽（.bss 全零空洞）
  → 伪造 waiter 的 rb 字段
  → rt_mutex_adjust_prio_chain 走悬空链
  → rb_erase 产生一次 8 字节写
  → 定向写关闭 SELinux、替换 cred、清零 uid
  → 目标进程 getuid() 返回 0，exec 常驻守护进程
```

### 3. 写原语

`rb_erase` 的 CASE 1 分支有两次写：

| 写 | 目标地址 | 写入值 | 条件 |
|---|---|---|---|
| STORE A（主写） | `victim = WW_ADDR` | `value = WW_VAL` | 总是发生 |
| STORE B（寄生写） | `value = WW_VAL` | `victim - 8` | 仅当 `value != 0` |

关键结论：

- **`value = 0` 是干净的单次写**：只清空目标地址，不触发寄生写；这是整套方案能成立的基础。
- `WW_VAL` 同时是“写入值”和“假锁/父节点地址”，必须是合法的内核地址；实测 `0xffffffc011c60000` 稳定可用。
- **不要用“窗口读”**：把 `tcp_mem` 的 `.data` 重定向去读内核内存时，`__do_proc_doulongvec_minmax` 的读路径会写回目标地址；指向活的 `task_struct` 会立即破坏它。

### 4. 四步 ROOT

| 步 | 假锁槽 | 二进制 | 目标 | 写入值 | 作用 |
|---|---|---|---|---|---|
| 1 | 槽 0 | `twsh8` | `selinux_state`（`0xffffffc011d63d18`） | `0xffffffc011c60000` | SELinux → Permissive |
| 2 | 槽 1 | `twsh8_slot1` | `task + 0x790`（`comm`） | `0xffffffc011c60000` | 验证 task 地址 |
| 3 | 槽 2 | `twsh8_slot2` | `task + 0x780`（`cred`） | `init_cred`（`0xffffffc011b11970`） | `cred` 换成 `init_cred` |
| 4 | 槽 3 | `twsh8_slot3` | `init_cred + 4` | `0` | `init_cred->uid/gid = 0` |

流程要点：

- 第 1 步必须先把 SELinux 切到 Permissive，否则 `insmod` 和读 `/data` 会被拒绝。
- 第 2 步用 `comm` 探针确认泄漏到的确实是自己的 `task_struct`；`comm` 从 `lkself` 变空才继续，否则立即终止，避免写坏无关内核对象。
- 第 3 步的 `value != 0` 必然产生寄生写，会污染 `init_cred->usage` 和 `uid`；所以必须有第 4 步清零。
- 第 4 步写完后：`task->cred = init_cred`，`uid/gid/euid = 0`，`cap_effective = 0x3ffffffff`（41 项权限全开）。
- 目标进程只轮询 `getuid()`，检测到 0 后 `exec` 常驻命令通道；**绝不能调用 `setuid` / `setresuid`**，否则 `commit_creds` 的 `BUG_ON(cred != real_cred)` 会触发 panic。

### 5. 关键偏移与全局地址

`task_struct`（大小 4096）：

| 字段 | 偏移 |
|---|---|
| `real_cred` | `+0x778` |
| `cred` | `+0x780` |
| `comm` | `+0x790` |
| `pi_lock` | `+0x854` |
| `stack` | `+0x68` |
| `tasks` | `+0x4c8` |
| `prio` | `+0xb4` |
| `pi_blocked_on` | `+0x878` |

`cred`（大小 176）：`usage +0x00`、`uid +0x04`、`gid +0x08`、`euid +0x14`、`cap_effective +0x38`。

常用全局地址（KASLR 关闭，运行时与静态镜像一致）：

| 符号 | 地址 |
|---|---|
| `init_task` | `0xffffffc011b03440` |
| `init_cred` | `0xffffffc011b11970` |
| `selinux_state` | `0xffffffc011d63d18` |
| `empty_zero_page` | `0xffffffc011c50000` |
| `_edata`（假锁空洞起点） | `0xffffffc011c4d200` |
| `modprobe_path` | `0xffffffc011b11f58` |

### 6. 假锁槽位

PI 链需要把一块内存当成 `rt_mutex` 操作；内核启动后 `.bss` 有一段全零空洞，全零恰好构成“空 rt_mutex + 空 rb 树”，这就是假锁槽的来源。

- 每个槽位间隔 `0x100`，基址 `0xffffffc011c4d200`。
- 同一进程内多次调用会自动换槽，但每个新进程从槽 0 开始。
- 已生成 `twsh8_slot0` 到 `twsh8_slot13` 共 14 个变体，每个只改 5 个字节。
- 一套流程需要 4 个槽，14 个槽有 3 倍余量；但**同一 boot 内不能重复执行整套流程**，会踩脏槽。
- 脚本用 `/data/local/tmp/.x60_lastboot` 记录 boot_id，拒绝在同一 boot 重跑；要重来必须先重启。

### 7. 崩机风险与健康判定

文档把风险分成几类：

| 风险 | 概率 | 后果 | 恢复 |
|---|---|---|---|
| 槽位复用 → `+0x154` 页错误 / `+0x7ec` BUG | 高（若重复执行） | 内核 panic、重启 | 重启即恢复 |
| 等到 `sched actor done` → `+0x114` 死循环 | 高（若等待方式错） | CPU 软锁死、看门狗复位 | 重启即恢复 |
| `comm` 探针失败仍继续写 | 中 | 破坏无关内核对象 | 重启即恢复 |
| 窗口读指向活 `task_struct` | 高（若尝试） | 立即崩溃 | 重启即恢复 |
| 目标进程调用 `setuid` | 高（若设计错） | `commit_creds` BUG_ON → panic | 重启即恢复 |
| `init_cred->usage` 污染 | 必然发生 | 内核线程随机异常 | 建议尽快重启 |

文档强调：本方案不写 `/boot`、`/system`、`/vendor`、`/persist`，也不刷 bootloader，所以“刷坏分区导致真砖”的路径不涉及；实际最常见的表现是内核 panic、半崩或看门狗重启。**但这不等于零风险**：模块版本不匹配、误操作、设备状态异常仍可能造成无法开机或数据损失，具体见文末免责声明。

半崩的识别与处理：

- 现象：adb 断开、触摸无响应、`adb shell` 卡住、亮屏但不响应。
- 判据按可信度：`ztest` 输出 `ZPAGE OK nz=0` > `pidof system_server` 非空 > `boot_id` 未变 > `uptime` 持续增长；`getenforce` 单独不可信。
- 处理顺序：先 `adb reboot`；adb 不通就长按电源键 10 秒以上；仍无效再考虑 recovery reboot。

每次操作后的健康检查：

```sh
/data/local/tmp/ztest          # 期望 ZPAGE OK nz=0
pidof system_server            # 期望非空
cat /proc/sys/kernel/random/boot_id   # 期望与操作前一致
cat /proc/uptime               # 期望持续增长
```

### 8. KSU 适配记录

目标是在 BL 锁定、没有匹配内核源码、不能刷 boot 的 X60 上跑起 KernelSU-Next（LKM 模式），现已跑通。

关键难点与解法：

- **没有可用源码**：官方只开放了 X60 Pro 的 4.19 源码，与 5.4.210 不符；改为从设备自己的 `vmlinux` 里提取内嵌 kheaders，得到与出厂内核完全一致的头文件和 `utsrelease.h`。
- **编译树**：用 `android_kernel_sony_sm8350`（5.4.229）做骨架，把 `SUBLEVEL` 改成 `210`，再覆盖提取出的头文件和 `/proc/config.gz`。
- **vermagic / CRC**：目标 vermagic 为 `5.4.210-android11-2-ga33ed033e3ff SMP preempt mod_unload modversions aarch64`；`module_layout` CRC 必须等于 `0x2ff52885`。先用最小 `hello.ko` 做门禁，确认 `sizeof(task_struct)=4096`、`cred_off=1920`、`comm_off=1936`、`sizeof(cred)=176`。
- **符号解析**：KSU 引用的部分内核符号没有 `EXPORT_SYMBOL`，编译后是 `SHN_UNDEF`；从 `/proc/kallsyms` 取绝对地址，把非导出符号改成 `SHN_ABS` 并填地址。本次导出符号 136 个、非导出绝对化 64 个、缺口 0。
- **uapi 对齐**：先编 uapi 6 / 34678，管理器提示版本过低；改用公开管理器对应的 uapi 5 / 33355 后正常。最终 `kernelsu_x60_uapi5.ko` 为 540,792 字节，md5 `d70e9111e03dc7560824985c856d3229`。

运行时链路：

```
GhostLock 临时 root（uid0）
  → insmod kernelsu.ko（LKM 接管，建立 ksu 域）
  → ksud 安装到 /data/adb/ksud
  → ksud debug set-manager com.rifsxd.ksunext
  → 管理器「工作中 / LKM (GK1)」，su 可用
```

已知限制：

1. 必须先有 GhostLock 的 `uid0` 才能 `insmod`，不是持久化 root。
2. 每次重启都要重跑，且 `doroot` 必须在该 boot 第一次执行（假锁槽每 boot 只有 14 个）。
3. `rmmod kernelsu` 会立刻 panic，换版本只能整机重启。
4. 管理器与模块的 **uapi 版本必须一致**（本机为 5），否则管理器报版本过低。
5. `kernelsu.ko` 与 `ksud` 必须成对使用，不要混用其他版本。

### 9. 成功记录

文档记录了两套独立复现：

| 次 | boot_id | 方式 | 结果 |
|---|---|---|---|
| 1 | `068b7e59-d1c3-483e-99dd-32deb54d55e0` | 手工执行 `run5.sh` | `uid=0`，`CapEff=0000003fffffffff` |
| 2 | `f5507ca0-50d8-45ca-abfc-26731d51333e` | 打包一键脚本 | `ROOT 成功` |

两次都在同一 boot 内完成、未重启，设备全程健康。关键证据是 `/data/local/tmp/ROOT_PROOF.txt` 和 `rootp.txt` 的属主为 `root root`——`uid=2000(shell)` 无法创建 root 属主文件。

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
