# JER-AN20 完整 Root 版说明（全集 capability + 精确 SID + 全类型 permissive + 自动 su）

## 一、交付版本与校验值

| 文件 | 说明 | MD5 |
| --- | --- | --- |
| `nova7p-root-full` | 完整版主程序（4987592 字节） | `af2d6a651e50383dce878612bf56f6a5` |
| `nova7p-root-guardian` | 守护版（pid=0 守护 + `u:r:shell:s0`，能力有限） | `4457e714b61599941643846817a5e346` |
| `nova7p-root-full.c` | 完整版父进程/编排器源码 | `9fc47f02f7836971bd1350f4903f3a1f` |
| `nova7p-root-full_embedded-core.so` | 内嵌核心 exploit 库 | `2ad07bda1d705b2612d751b059585b81` |
| `nova7p-root-full_embedded-su` | 内嵌 su 客户端/常驻守护二进制（424200 字节） | `0cd862de64eb5badc28701d6068e91a1` |
| `nova7p-root-full_su.c` | su 客户端/守护进程源码 | `1f1d44f1c95c32179739258c4ae6bce9` |
| `nova7p-root-guardian.c` | 守护版源码 | `689c772a609a1115a05dd89c6df380c1` |

校验文件：`nova7p-root-versions.md5`（已通过 `md5sum -c`）。
SHA256：`nova7p-root-full` = `3c8fef6617a699f46e08c086afaf4053cf2d1921350633cd6ef26805382f1d92`；
`nova7p-root-guardian` = `660ea11784d484f1172e8dc098fa1138c6ea18d1418ef54a6f6766b4879a505f`；
`nova7p-root-full.c` = `29ad9c39cfb9b44aeb87c783e2579db39e0a919f2da6f60bda2d0815a3d5a3b2`；
`nova7p-root-full_embedded-su` = `b7c22247f6d7b511d87a71f5695019baa4560fe8fc803ce876f1eb0166db07de`；
`nova7p-root-guardian.c` = `a14c7f05a85059af7b8d4c92b26f68da5ccd76951d6731e6d14f26ef39c4712f`。

## 二、完整版最终功能与验证结果

### 2.1 自动安装 su 与自动切换 su

- 工具内嵌静态 su 客户端/守护二进制；根子进程写 `/data/local/tmp/su`，通过 adbd mount namespace 的 overlayfs 在 `/apex/com.android.art/bin` 叠加可写层（保留原 dalvikvm/dex2oat），写入 `/apex/com.android.art/bin/su`（0755）。
- 该目录在 adb shell 默认 PATH 中，安装后直接 `su` 即可调用；`which su` 返回 `/apex/com.android.art/bin/su`。
- 根子进程 `exec /data/local/tmp/su --daemon` 常驻，监听抽象 Unix socket `@jer_su_daemon`，日志 `/data/local/tmp/su_daemon.log`。
- 父工具检测到 daemon 就绪后自动 `exec /data/local/tmp/su`，从直接 root shell 改为自动切换为 su root shell（提示符 `HWJER:/ #`）；支持 `su -c "命令"`。
- 自动 su 会话中实测：`id` 输出 `uid=0(root) gid=0(root) groups=0(root) context=u:r:installd:s0`；`Uid/Gid/Groups` 全 0；`CapInh/CapPrm/CapEff/CapBnd/CapAmb` 全为 `000001ffffffffff`；`/proc/self/attr/current` 为 `u:r:installd:s0`；可 `ls /data`。
- 退出自动会话后普通 adb shell 为 uid=2000、`u:r:shell:s0`；`su` 仍可用，`su -c` 实测返回 uid=0、全集 capability、`u:r:installd:s0`、可读 `/data`。

### 2.2 核心技术路线

1. **KASLR 与任务定位**：tracefs `sched_blocked_reason` 泄漏 slide；SLOTWRITE（`rb_erase` one-child erase）临时把 `random_table[4].data` 指向 `init_task.tasks.prev`，通过 boot_id 读取新 fork 子进程 `task_struct` 地址。
2. **内核批量读 oracle**：把 `random_table[0].data` 指向任意内核地址，利用 `proc_dointvec` 读 `/proc/sys/kernel/random/poolsize`；写 maxlen 时使用 data 字段高半部分（0x3b66d8c）保留 mode=0x124 世界可读。通过 oracle 读取 `cred`、`security/tsec`、新的 `cred2/sec2`。
3. **精确动态 SID**：无候选 SID 表；子进程写 `/proc/self/attr/current` 为 `u:r:installd:s0`（setcon），由内核当前 boot sidtab 动态解析；本轮实测 SID=1342（不同 boot 会变），读回校验。
4. **SELinux 全类型 permissive（保持 initialized）**：读取真实 `selinux_state.policy`（本次 `0xfffffffeafff0d80`）0x800 字节头部；在内核 `.bss` 空白页构造假策略副本，动态读取 `nprim=3814`，构造覆盖全部 primary type 的 dense permissive ebitmap（10 个节点），修改副本 permissive_map 并替换 `selinux_state.policy`，刷新 AVC slots/active_nodes。`getenforce` 保持 `Enforcing`，上下文显示正常，所有类型按 permissive 放行。为使常驻 su daemon 在工具退出后继续可用，该假策略保持到本次重启（重启自动清除）。
5. **全集 capability**：对 `cred2+0x28/+0x30/+0x38/+0x40/+0x48` 五个字段用两次重叠写构造 `0x000001ffffffffff`（先 `0xffffff80ffffffff`，再在字段+4 写 `0xffffff80000001ff`），exec 后 ambient 携带全集进入 root shell 及 su 子进程。
6. **HKIP 真实 PID 路径**：`setresgid→setgroups→setresuid` 提交凭据，`hkip_update_xid_root` 以真实 `task->pid` 完成 HVC 校验；无 pid=0 守护。
7. **tsec 修复**：setuid 后验证并清零 `sec2+8` 的 exec/create sid，对 `sec2+16/+20` 写 ZERO_PTR 修复 keycreate/sockcreate。
8. **su 安装/daemon**：客户端/daemon 通过抽象 socket 通信，daemon 为每个连接分配 PTY、启动 `/system/bin/sh -i` 并转发；客户端 `client_pump` 修复了 exit 挂起。
9. **稳定性修复**：`random_table[0]` 的 data/maxlen/mode/child 与 `random_table[4].data` 精确恢复；poolsize=4096、boot_id 正常 UUID；临时 ashmem fops 劫持每次写回原指针并读回校验；退出前关闭 tracefs。

## 三、使用方式

```bash
adb push nova7p-root-full /data/local/tmp/nova7p-root-full
adb shell chmod 755 /data/local/tmp/nova7p-root-full
adb shell /data/local/tmp/nova7p-root-full
```

- 运行约 7 分钟；完成后自动安装 su、启动 daemon，并自动切换到 `HWJER:/ #` 的 su root shell。
- 输入 `exit` 会立即退出 root shell 回到普通 adb shell；同一 boot 内可随时再次执行 `su` 或 `su -c "命令"`。
- 重启后 daemon、su 挂载、内核内存修改全部消失；需重新运行工具一次。

## 四、能力边界与注意事项

1. 自动 su 安装与常驻 daemon 仅限当前 boot；重启后需重新运行工具。
2. 工具退出后全类型 permissive 假策略保持到本次重启，以保证 su daemon/客户端可用；`getenforce` 仍显示 Enforcing，重启后恢复真实 enforcing。
3. 全集 capability 通过重叠写构造，存在物理 4GB 边界/低物理页附带写；上一构建 22 分钟以上稳定，但属内核内存级原语，建议多轮重启继续观察。
4. 依赖当前固件 JER-AN20 / Kirin985 / 5.10.43 的内核与策略偏移，系统升级后需重新适配。
5. 守护版为旧 pid=0 路径，仅作历史兼容；完整功能请使用 `nova7p-root-full`。
6. 暂无卸载 su/停止 daemon 的命令；重启即可完全清理当前 boot 状态。
