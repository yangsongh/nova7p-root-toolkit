# JER-AN20 Full Root Toolkit

针对 **JER-AN20（华为 nova7 Pro / Kirin985 / Linux 5.10.43）** 的内核提权与 su 安装工具集，基于 CVE-2026-43499 GhostLock 研究整理。仅用于你拥有或获授权测试的设备安全研究。

## 功能特性

- 真实 PID 获取 root（不使用 pid=0 守护）；`uid/gid/groups` 全 0；可读 `/data`。
- 全集 capability：`CapInh=Prm=Eff=Bnd=Amb=000001ffffffffff`。
- 精确动态 SID：通过内核 `setcon` 当前 boot sidtab 解析 `u:r:installd:s0`，不使用候选 SID 表。
- SELinux 全类型 permissive 绕过：替换为全 primary type permissive 的假 policy 副本并刷新 AVC，保持 `getenforce=Enforcing` 且上下文解析正常；重启自动恢复。
- 自动安装 `su` 到 `/apex/com.android.art/bin/su` 和 `/data/local/tmp/su`（adbd mount namespace 内 overlayfs），启动常驻 root su daemon，并自动切换为 su root shell。
- 支持 `exit` 立即退出自动 su 会话（即使调用方保持 stdin 打开），同一 boot 内可再次 `su` / `su -c`。
- 标题行 ANSI 黄色，其余状态输出彩色。
- 附旧守护版（pid=0 + `u:r:shell:s0`，仅历史兼容）及其 exit 修复。

## 快速使用

```bash
adb push bin/nova7p-root-full /data/local/tmp/nova7p-root-full
adb shell chmod 755 /data/local/tmp/nova7p-root-full
adb shell /data/local/tmp/nova7p-root-full
```

运行约 7 分钟后自动安装 su、启动 daemon 并进入 `HWJER:/ #`（su root shell）。输入 `exit` 返回普通 adb shell；之后同一 boot 内可直接：

```bash
su
su -c "id; cat /proc/self/attr/current; grep Cap /proc/self/status"
```

重启后所有内核修改、daemon、su 挂载消失，需要重新运行工具一次。

## 仓库结构

```text
bin/
  nova7p-root-full            完整版（推荐使用）
  nova7p-root-guardian        守护版（legacy，pid=0，能力有限）
src/full/
  parent.c                    完整版父进程：oracle、全集 cap、setcon、su 安装/自动切换
  su_daemon.c                 su 客户端/守护进程（含 exit 修复）
  jerblob_v2.S / subin.S      内嵌核心与 su 二进制的汇编包装
src/guardian/
  guardian.c                  守护版源码（exit 修复版）
  guardblob.S
src/core/                     JER-AN20 核心 exploit 源码（ionhw 目标目录与构建文件）
prebuilt/
  cve_v2.so                   已编译核心（供内嵌与重建使用）
  su_daemon_jer               已编译 su 客户端/守护（供内嵌）
docs/FULL_ROOT_JER-AN20.md    完整技术路线、验证结果与边界说明
logs/                         干净启动验证、exit 修复验证、su 验证、稳定性观察日志
scripts/build_tool.sh         重建主工具的示例脚本
```

## 构建

需要 Android NDK clang（本机为 `/d/AndroidSdk/ndk/28.2.13676358`）与 Windows MSYS Bash。

```bash
export PATH="/d/msys64/usr/bin:/d/msys64/mingw64/bin:$PATH"
export ANDROID_NDK_HOME=/d/AndroidSdk/ndk/28.2.13676358
CC=/d/AndroidSdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android21-clang.cmd

# 重建 su（可选；prebuilt 已提供）
"$CC" -O2 -static -s -o prebuilt/su_daemon_jer src/full/su_daemon.c

# 重建完整版
bash scripts/build_tool.sh
```

核心源码位于 `src/core/`（JER-AN20 target 与裁剪后的 ionhw 构建文件），构建方式见 `src/core/README.md`。

## 实测摘要（干净启动）

- `id`：`uid=0(root) gid=0(root) groups=0(root) context=u:r:installd:s0`
- `/proc/self/status`：Uid/Gid/Groups 全 0，NoNewPrivs 0；
  `CapInh/CapPrm/CapEff/CapBnd/CapAmb = 000001ffffffffff`。
- `/proc/self/attr/current` = `u:r:installd:s0`；可 `ls /data`。
- `exit` 修复验证：保持 stdin 不关闭时 `exit` 后客户端立即返回，`rc=0`；守护版同样返回 `rc=0`。
- 上一构建（仅差 su 客户端 exit 判断）在常驻 su daemon 状态下完成 >22 分钟稳定性观察，无 panic/自动重启；本次 exit 修复版按用户要求未重复 20 分钟测试，已完成干净启动完整运行与退出验证。

详细说明、哈希与边界请见 [docs/FULL_ROOT_JER-AN20.md](docs/FULL_ROOT_JER-AN20.md)。

## 安全与边界

- 仅限你在拥有或明确授权的设备上用于安全研究；请遵守当地法律法规。
- Root 与 su daemon 仅在当前 boot 有效；重启后清除。
- 工具退出后全类型 permissive 假策略保持到重启以保证 daemon 可用；`getenforce` 仍显示 Enforcing。
- 全集 capability 构造涉及重叠写与物理边界页附带写，属内核内存级原语，建议多轮重启/不同负载继续观察。
- 依赖当前固件内核/策略布局（JER-AN20 / Kirin985 / 5.10.43），系统升级后偏移可能失效。
- 本项目不修改 boot/dtbo/vbmeta/system 等被 bootloader 校验的分区；磁盘写入仅在 `/data/local/tmp`，不影响 AVB/verified boot。
