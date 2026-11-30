# NSK macOS Provider（§12，Phase 16 交付：Seatbelt PoC）

当前状态：**Seatbelt PoC（已实测验证）**。macOS 没有 namespace / cgroups
机制，Provider 使用操作系统实际提供的能力，并如实上报（§9.3 六态）：

| 能力 | 状态 | 机制 |
| --- | --- | --- |
| 文件系统隔离 | ✅ Available（探针实测） | sandbox-exec 拒绝式 profile（CLI 不可用时进程内 `sandbox_init`）：仅 workspace + 可写清单可写 |
| 网络隔离 | ✅ Available（探针实测） | `(deny network*)` / LoopbackOnly 白名单（同一份 profile，两种落地方式） |
| no_new_privileges | ✅ Available（实测 sudo 被拒） | 拒绝式 profile 天然拒绝 setuid exec |
| rlimits（NOFILE/FSIZE/CPU） | ✅ Available | supervisor pre-exec setrlimit |
| 内存限制 | ⚠️ Available（reactive） | 看门狗（proc_pid_rusage 轮询 + 杀树；有超调窗口） |
| 进程数限制 | ⚠️ Available（reactive） | 组大小轮询 + 杀树（有超调窗口） |
| 进程树终止 | ✅ Available | 进程组 SIGTERM→SIGKILL |
| process/ipc/uts 隔离 | ❌ Unsupported | 无机制（策略请求即拒绝） |
| RLIMIT_AS / RLIMIT_NPROC | ❌ Unsupported | 实测 AS 返回 EINVAL；NPROC 是 per-user 语义 |
| seccomp / 权限丢弃 / 磁盘配额 | ❌ Unsupported | 无机制 |

## 机制细节（§12.2 验证结果）

- **sandbox-exec / Seatbelt**：Apple 标记废弃，但随 macOS 发行（macOS 26
  实测可用）。探针做功能验证（profile 下**两条落地路径**都可执行 +
  拒绝式写隔离生效）才报告 Available；profile 为**拒绝式 allow-list**（无 `(allow default)`）：
  `file-read*` 全局允许（dyld/framework 不可避免）、`file-write*` 仅
  workspace（canonical 路径）+ `writable_paths` + `/dev/null`、
  `process-exec*/process-fork/sysctl-read` 允许、网络按策略。
- **诚实边界**：`filesystem.deny_host_paths` 与 `isolate_root` 无法被
  Seatbelt 满足 → prepare 直接拒绝（不会静默降级）。读路径无法按路径收敛
  （见上），这是 PoC 的明确限制。
- **资源控制**：RLIMIT_AS 在 macOS 上不可用（setrlimit 返回 EINVAL），
  RLIMIT_NPROC 是 per-user 语义（统计无关进程，不可用于单沙盒限制）。
  内存与进程数限制由 **supervisor watchdog**（`nsk-supervisor::watchdog`，
  §7.2）反应式执行：轮询组内进程的 physical footprint / 数量，超限即
  SIGTERM→SIGKILL 整组；击杀作为确定性证据写入 `oom_events` /
  `pids_limit_hits`（§7.4），状态机据此给出 `MemoryLimitExceeded` /
  `ProcessLimitExceeded`。
- **私有 API**：全部依赖公开 CLI（sandbox-exec）与 libc 公开调用
  （proc_pid_rusage / proc_listallpids），符合 §12.2「不依赖未经验证的
  私有 API」。

## 机制守门与 L1 内联后备（2026-11-30）

`sandbox-exec` 被 Apple 弃用近十年，机制本身仍在（本机 macOS 26.6.2 实测：
platform 签名、系统 511 个 `.sb` profile），但「还在」不应是假设。因此探针与
执行路径各加一层（源自
[macos-sandbox-alternative-evaluation.md](macos-sandbox-alternative-evaluation.md)
§6 的 L1）：

1. **机制基线（每次探测都记录）**：`sandbox-exec` 是否存在、是否仍为
   **platform 签名**（`codesign -d --verbose=2` 判 `Platform identifier=`）、
   OS 版本与架构（`uname`）。三者写入诊断（`NSK1104`；失去平台签名时改报
   `NSK1101` 降级），因此「机制被替换/降级」在 `doctor` 输出里可见，而不是
   等用户撞上 `EPERM`。
2. **进程内后备路径（L1）**：`supervisor` 的 pre-exec 钩子里直调
   `sandbox_init(profile, 0, &err)` 应用**同一份** SBPL——不再依赖外部二进制。
   钩子在 `exec` 前完成三件事：
   - 应用 profile；失败即中止子进程（fail-closed）；
   - **应用后功能自检**：尝试以 `O_CREAT|O_EXCL` 创建一个「越权」金丝雀文件
     （位于写白名单之外、父进程本可写的位置，如 `/private/var/tmp`）。创建
     **成功**说明 profile 没有生效 → 中止子进程，绝不在无沙箱状态下继续；
   - 失败原因经专用管道回传父进程（std 只回传 errno），`spawn` 错误里能看到
     「sandbox_init failed: …」或「canary write succeeded」，两类失败对运维
     的含义完全不同。
3. **启用条件**：L0（CLI）验证通过时**始终**走 CLI；后备仅在 CLI 缺失或功能
   自检不过时启用，并在能力报告与 `prepare` 诊断/日志中标注「经未文档化的
   后备路径生效」——能力口径不变（§2.4 / §2.6），不构成「官方支持」声明。
   `MacOSProviderConfig::prefer_inline_fallback` 可强制走后备（运维开关，也是
   在 CLI 仍可用的主机上测试后备的唯一方式）。
4. **探针不等到出事才验证**：每次探测都用真实 spawn 验证后备路径（`true` 在
   内联 profile 下可执行 + 越权 `touch` 被拒），因此后备在需要之前就是
   「已知可用」；两路径都失败 → `filesystem/network_isolation` 如实报
   `Unsupported`（CLI 缺失）/ `Failed`（存在但自检不过），隔离请求 fail-closed。

**已知约束（如实记录）**：

- 直调 `sandbox_init` 传内联 SBPL 属**未文档行为**（SDK 头文件只承诺
  `SANDBOX_NAMED`，函数自 10.8 起标弃用），所以它只是后备，不是迁移目标。
- `sandbox_init` **非 async-signal-safe**（要解析 SBPL、会分配内存），而钩子
  运行在 fork 之后、exec 之前的多线程进程子副本里（tokio runtime）。钩子本身
  不在调用前分配（所有 `CString` 都在父进程构造），但库内部仍有分配——另一个
  线程恰在 fork 瞬间持有分配器锁时子进程可能挂起。这是选 CLI 为默认路径的
  原因之一；若该风险日后被现实触发，L1.5 的正确解法是「自 re-exec 单线程
  引导进程」（先 `sandbox_init` 再 `exec`），而不是继续加重 pre-exec 钩子。
- 后备路径的**成功**分支无法在「进程自身已被沙箱包裹」的环境里验证
  （`sandbox_apply` 返回 `EPERM`，见 [testing.md](testing.md)），由 macOS CI
  的 `inline_fallback_enforces_the_same_boundary` 覆盖；本机该类用例会跳过。

## CLI 用法

```sh
cargo run -p nsk-cli -- doctor --provider macos
cargo run -p nsk-cli -- run --provider macos --relax-unsupported -- /bin/echo hi
```

`--relax-unsupported` 按探针结果关闭平台无法提供的隔离域（process/ipc/uts
namespace 与 host-path 隐藏），所有降级都记录在结果 diagnostics 中。

## 验收测试

`crates/nsk-provider-macos/tests/isolation_macos.rs`（macOS 上运行，
macOS CI 覆盖）：隔离 echo、workspace 外写入被拒（EPERM）、setuid 拒绝、
网络禁用（errno 1）、LoopbackOnly、内存看门狗、进程看门狗、输出限制、
strict profile 拒绝、**L1 内联后备等价性**（强制走后备：工作区可写、越界写被
拒并报 `EPERM`；后备未验证的主机自动跳过）。

## 后续方向

- ~~Endpoint Security / App Sandbox 契约范围评估~~：2026-11-30 已完成，
  见 [macos-sandbox-alternative-evaluation.md](macos-sandbox-alternative-evaluation.md)。
  结论：**保持 sandbox-exec 作为 PoC 级边界**——App Sandbox 需编译期
  签名绑定容器、无法表达运行期路径作用域与 `LoopbackOnly`，不适用；
  Endpoint Security 文件域可替代但需 root + Apple 授予的受限
  entitlement + 签名 bundle，且网络域无文档化授权事件（入站 `bind`/
  `listen` 无授权），仅列为 L2 预案；直调 `sandbox_init` 传内联 SBPL
  属未文档行为，只能作 CLI 缺失时的后备（L1）；虚拟化属强隔离档而非
  进程级后继。评估同时把"机制被移除/语义静默变化"的可观测信号与降级
  动作固化下来（fail-closed 语义不变）。
- ~~sandbox-exec 消失预案（机制基线 + 进程内 `sandbox_init` 后备）~~：
  2026-11-30 已完成，见上文「机制守门与 L1 内联后备」。
- 读路径收敛（白名单化 file-read）需要维护完整系统路径清单，收益/成本
  待评估；
- 看门狗超调窗口收紧（更短轮询 / kqueue 事件）。
