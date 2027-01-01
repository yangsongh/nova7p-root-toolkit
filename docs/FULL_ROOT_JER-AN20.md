# JER-AN20 完整 Root 版说明（全集 capability + 精确 SID + 全类型 permissive + 自动 su + exit 修复）

## 一、交付版本与校验值

| 文件 | 说明 | MD5 |
| --- | --- | --- |
| `nova7p-root-full` | 完整版主程序（4987592 字节，已修复 su root shell 输入 exit 卡住） | `af2d6a651e50383dce878612bf56f6a5` |
| `nova7p-root-guardian` | 守护版（已修复 exit 卡住，并清理旧字眼/改用新核心，pid=0 守护 + `u:r:shell:s0`，能力有限） | `4457e714b61599941643846817a5e346` |
| `nova7p-root-full.c` | 完整版父进程/编排器源码 | `9fc47f02f7836971bd1350f4903f3a1f` |
| `nova7p-root-full_embedded-core.so` | 内嵌核心 exploit 库 | `2ad07bda1d705b2612d751b059585b81` |
| `nova7p-root-full_embedded-su` | 内嵌 su 客户端/常驻守护二进制（424200 字节） | `0cd862de64eb5badc28701d6068e91a1` |
| `nova7p-root-full_su.c` | su 客户端/守护进程源码（含 exit 修复） | `1f1d44f1c95c32179739258c4ae6bce9` |
| `nova7p-root-guardian.c` | 守护版源码（exit 修复版） | `689c772a609a1115a05dd89c6df380c1` |
| `nova7p-root-full_验证.log` | exit 修复后干净启动验证日志（去 ANSI） | 3224 字节 |
| `nova7p-root-full_验证_彩色.log` | 同一轮验证的彩色原始输出 | — |
| `nova7p-root-guardian_exit修复验证.log` | 守护版 exit 修复后干净启动验证日志 | 1460 字节 |
| `nova7p-root-full_su验证.log` | 工具退出后 su 可用性/su -c 全集能力验证 | 1759 字节 |
| `nova7p-root-full_稳定性观察.log` | 上一构建（exit 修复前）常驻 su daemon 状态 >22 分钟稳定观察 | 1532 字节 |

校验文件：`nova7p-root-versions.md5`（已通过 `md5sum -c`）。
SHA256：`nova7p-root-full` = `3c8fef6617a699f46e08c086afaf4053cf2d1921350633cd6ef26805382f1d92`；
`nova7p-root-guardian` = `660ea11784d484f1172e8dc098fa1138c6ea18d1418ef54a6f6766b4879a505f`；
`nova7p-root-full.c` = `29ad9c39cfb9b44aeb87c783e2579db39e0a919f2da6f60bda2d0815a3d5a3b2`；
`nova7p-root-full_embedded-su` = `b7c22247f6d7b511d87a71f5695019baa4560fe8fc803ce876f1eb0166db07de`；
`nova7p-root-guardian.c` = `a14c7f05a85059af7b8d4c92b26f68da5ccd76951d6731e6d14f26ef39c4712f`。

## 二、本次修复：输入 exit 卡住只能 Ctrl+C

### 根因

- 自动 su root shell 由 su 客户端与 daemon 双向转发实现：daemon 在 PTY 中启动 `/system/bin/sh -i`，客户端把 adb shell 的 stdin/stdout 与 daemon 的 Unix socket 对接。
- 旧客户端交互转发使用双向 `pump_pair(STDIN_FILENO, fd)`：当 root shell 退出、daemon 关闭 socket 写端后，客户端只对 stdin 执行 `shutdown`，但 `stdin`（交互式 adb shell/终端）仍然打开，客户端继续等待 stdin 可读，因此表现为输入 `exit` 后卡住，只能 Ctrl+C 杀掉客户端。

### 修复

- 在 `su_daemon.c` 中新增专用 `client_pump()`：同时监听 stdin 与 daemon socket；**一旦 daemon 侧 EOF/挂断（root shell 已退出）立即返回并退出客户端**，不再等待 stdin 关闭。
- stdin 真正 EOF（如 Ctrl-D）时只半关闭到 daemon 的写方向，随后继续读取 daemon 剩余输出直到其关闭。
- daemon 侧 shell 退出流程不变：关闭 PTY master 后结束转发并回收 shell 子进程。

### 实测

- 使用 Python 启动 `adb shell`，写入 `id`、`grep`、`cat`、`echo BEFORE_EXIT_OK`、`exit` 后**故意保持 stdin 打开 520 秒以上不关闭**；结果客户端在 `exit` 后立即返回：`EXIT_RETURNED rc=0 elapsed=414.5`（414.5 秒为整个 exploit 运行耗时，未额外等待 stdin 超时）。
- 日志显示 root shell 中 `id` 为 uid=0、全集 capability、`u:r:installd:s0`，`BEFORE_EXIT_OK` 正常输出，`exit` 后无卡顿返回普通 adb shell。
- 退出后同一 boot 内普通 shell `which su` 仍为 `/apex/com.android.art/bin/su`，`su -c` 仍返回 uid=0、全集 capability、`u:r:installd:s0`、可读 `/data`。

## 三、守护版（nova7p-root-guardian）修复

- 源码存在：`实验记录/onetap/nova7p-root.c`（对应旧守护版），修复版为 `nova7p-root-guardian.c`，并已重新编译为 `nova7p-root-guardian`。
- 修复内容：
  1. 根子进程 fork shell 后，将守护子进程的 fd 0/1/2 全部重定向到 `/dev/null` 并关闭 3..255 继承 fd，避免正常 root shell 退出后仍持有 adb 终端/管道导致不返回；
  2. 父进程失败退出时清理已 fork 的子进程；
  3. 每次重试重新写入内嵌核心文件（核心退出时会 unlink 自身预加载文件，旧版仅启动时写一次）；
  4. op 成功判定要求完整 exploit chain 完成，不再只因打印 SLOTWRITE 日志就误判成功；
  5. 清理旧禁用字眼/路径，内嵌核心更新为清理后的新核心。
- 干净启动实测：输入 `id`、`echo GUARDIAN_BEFORE_EXIT_OK`、`exit` 并保持 stdin 打开，守护版返回 `GUARDIAN_EXIT_RETURNED rc=0 elapsed=201.8`，无卡顿；输出 `uid=0(root) ... context=u:r:shell:s0`、`GUARDIAN_BEFORE_EXIT_OK`、`normal root shell exited; pid0 guardian still alive (no panic)`。
- 守护版仍为旧设计（pid=0 守护、`u:r:shell:s0`、能力有限），仅作为历史兼容版本保留；推荐使用 `nova7p-root-full`。

## 四、完整版最终功能与验证结果

### 4.1 自动安装 su 与自动切换 su

- 工具内嵌静态 su 客户端/守护二进制；根子进程写 `/data/local/tmp/su`，通过 adbd mount namespace 的 overlayfs 在 `/apex/com.android.art/bin` 叠加可写层（保留原 dalvikvm/dex2oat），写入 `/apex/com.android.art/bin/su`（0755）。
- 该目录在 adb shell 默认 PATH 中，安装后直接 `su` 即可调用；`which su` 返回 `/apex/com.android.art/bin/su`。
- 根子进程 `exec /data/local/tmp/su --daemon` 常驻，监听抽象 Unix socket `@jer_su_daemon`，日志 `/data/local/tmp/su_daemon.log`。
- 父工具检测到 daemon 就绪后自动 `exec /data/local/tmp/su`，从直接 root shell 改为自动切换为 su root shell（提示符 `HWJER:/ #`）；支持 `su -c "命令"`。
- 自动 su 会话中实测：`id` 输出 `uid=0(root) gid=0(root) groups=0(root) context=u:r:installd:s0`；`Uid/Gid/Groups` 全 0；`CapInh/CapPrm/CapEff/CapBnd/CapAmb` 全为 `000001ffffffffff`；`/proc/self/attr/current` 为 `u:r:installd:s0`；可 `ls /data`。
- 退出自动会话后普通 adb shell 为 uid=2000、`u:r:shell:s0`；`su` 仍可用，`su -c` 实测返回 uid=0、全集 capability、`u:r:installd:s0`、可读 `/data`。

### 4.2 标题颜色

- 标题行 `CVE-2026-43499 GhostLock - JER-AN20 full root (CAPEFF + SELinux sid)` 已单独改为 ANSI 黄色（`ESC[33m`）；原始彩色日志字节已核对为 `1b 5b 33 33 6d`。
- 其他输出：`[+]` 绿色、`[*]` 青色、`[-]` 红色、分隔线粗黄。

### 4.3 核心技术路线

1. **KASLR 与任务定位**：tracefs `sched_blocked_reason` 泄漏 slide；SLOTWRITE（`rb_erase` one-child erase）临时把 `random_table[4].data` 指向 `init_task.tasks.prev`，通过 boot_id 读取新 fork 子进程 `task_struct` 地址。
2. **内核批量读 oracle**：把 `random_table[0].data` 指向任意内核地址，利用 `proc_dointvec` 读 `/proc/sys/kernel/random/poolsize`；写 maxlen 时使用 data 字段高半部分（0x3b66d8c）保留 mode=0x124 世界可读。通过 oracle 读取 `cred`、`security/tsec`、新的 `cred2/sec2`。
3. **精确动态 SID**：无候选 SID 表；子进程写 `/proc/self/attr/current` 为 `u:r:installd:s0`（setcon），由内核当前 boot sidtab 动态解析；本轮实测 SID=1342（不同 boot 会变），读回校验。
4. **SELinux 全类型 permissive（保持 initialized）**：读取真实 `selinux_state.policy`（本次 `0xfffffffeafff0d80`）0x800 字节头部；在内核 `.bss` 空白页构造假策略副本，动态读取 `nprim=3814`，构造覆盖全部 primary type 的 dense permissive ebitmap（10 个节点），修改副本 permissive_map 并替换 `selinux_state.policy`，刷新 AVC slots/active_nodes。`getenforce` 保持 `Enforcing`，上下文显示正常，所有类型按 permissive 放行。为使常驻 su daemon 在工具退出后继续可用，该假策略保持到本次重启（重启自动清除）。
5. **全集 capability**：对 `cred2+0x28/+0x30/+0x38/+0x40/+0x48` 五个字段用两次重叠写构造 `0x000001ffffffffff`（先 `0xffffff80ffffffff`，再在字段+4 写 `0xffffff80000001ff`），exec 后 ambient 携带全集进入 root shell 及 su 子进程。
6. **HKIP 真实 PID 路径**：`setresgid→setgroups→setresuid` 提交凭据，`hkip_update_xid_root` 以真实 `task->pid` 完成 HVC 校验；无 pid=0 守护。
7. **tsec 修复**：setuid 后验证并清零 `sec2+8` 的 exec/create sid，对 `sec2+16/+20` 写 ZERO_PTR 修复 keycreate/sockcreate。
8. **su 安装/daemon**：见 4.1；客户端/daemon 通过抽象 socket 通信，daemon 为每个连接分配 PTY、启动 `/system/bin/sh -i` 并转发；客户端 `client_pump` 修复了 exit 挂起。
9. **稳定性修复**：`random_table[0]` 的 data/maxlen/mode/child 与 `random_table[4].data` 精确恢复；poolsize=4096、boot_id 正常 UUID；临时 ashmem fops 劫持每次写回原指针并读回校验；退出前关闭 tracefs。
10. **输出/字眼**：新源码、核心、su、守护版、二进制、日志、文档三旧禁用字眼计数均为 0。

### 4.4 稳定性说明

- 用户明确本次无需再做 20 分钟测试，因此 exit 修复版只进行了功能/退出验证。
- 上一构建（仅差 su 客户端交互退出逻辑）已在常驻 su daemon + permissive 状态下完成干净启动后 >22 分钟观察：uptime 455→1759 单调递增、boot_id 不变、无 panic/重启，期间与结束时 `su -c` 均返回全集 capability。详见 `nova7p-root-full_稳定性观察.log`。
- 本次修复只改变客户端在 socket 对端关闭时的退出判断，不改变内核利用、daemon、策略、能力路径；最终构建已完成干净启动完整运行及保持 stdin 打开的 exit 返回验证。

## 五、使用方式

```bash
adb push nova7p-root-full /data/local/tmp/nova7p-root-full
adb shell chmod 755 /data/local/tmp/nova7p-root-full
adb shell /data/local/tmp/nova7p-root-full
```

- 运行约 7 分钟；完成后自动安装 su、启动 daemon，并自动切换到 `HWJER:/ #` 的 su root shell。
- 输入 `exit` 会立即退出 root shell 回到普通 adb shell；同一 boot 内可随时再次执行 `su` 或 `su -c "命令"`。
- 重启后 daemon、su 挂载、内核内存修改全部消失；需重新运行工具一次。

## 六、能力边界与注意事项

1. 自动 su 安装与常驻 daemon 仅限当前 boot；重启后需重新运行工具。
2. 工具退出后全类型 permissive 假策略保持到本次重启，以保证 su daemon/客户端可用；`getenforce` 仍显示 Enforcing，重启后恢复真实 enforcing。
3. 全集 capability 通过重叠写构造，存在物理 4GB 边界/低物理页附带写；上一构建 22 分钟以上稳定，但属内核内存级原语，建议多轮重启继续观察。
4. 依赖当前固件 JER-AN20 / Kirin985 / 5.10.43 的内核与策略偏移，系统升级后需重新适配。
5. 守护版为旧 pid=0 路径，仅作历史兼容；完整功能请使用 `nova7p-root-full`。
6. 暂无卸载 su/停止 daemon 的命令；重启即可完全清理当前 boot 状态。
