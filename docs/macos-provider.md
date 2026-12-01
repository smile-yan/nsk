# NSK macOS Provider（§12，Phase 16 交付：Seatbelt PoC）

当前状态：**Seatbelt PoC（已实测验证）**。macOS 没有 namespace / cgroups
机制，Provider 使用操作系统实际提供的能力，并如实上报（§9.3 六态）：

| 能力 | 状态 | 机制 |
| --- | --- | --- |
| 文件系统隔离 | ✅ Available（探针实测） | sandbox-exec 拒绝式 profile（CLI 不可用时进程内 `sandbox_init`）：仅 workspace + 可写清单可写 |
| 网络隔离 | ✅ Available（探针实测） | `(deny network*)` / LoopbackOnly 白名单（同一份 profile，两种落地方式） |
| no_new_privileges | ✅ Available（实测 sudo 被拒） | 拒绝式 profile 天然拒绝 setuid exec |
| rlimits（NOFILE/FSIZE/CPU） | ✅ Available | supervisor pre-exec setrlimit |
| 内存限制 | ⚠️ Available（reactive） | 看门狗（proc_pid_rusage 自适应采样 + 立即杀树；超调 ≈ 一个采样间隔） |
| 进程数限制 | ⚠️ Available（reactive） | kqueue `NOTE_FORK`/`NOTE_EXIT` 成员跟踪 + 立即杀树（超调 ≈ 1 个进程） |
| 进程树终止 | ✅ Available | 进程组 SIGTERM→SIGKILL |
| process/ipc/uts 隔离 | ❌ Unsupported | 无机制（策略请求即拒绝） |
| RLIMIT_AS / RLIMIT_NPROC | ❌ Unsupported | 实测 AS 返回 EINVAL；NPROC 是 per-user 语义 |
| seccomp / 权限丢弃 | ❌ Unsupported | 无机制 |
| 磁盘配额（硬） | ❌ Unsupported | APFS 配额是卷粒度（`diskutil apfs -quota`，需 root + 独立卷），Seatbelt 无容量规则；见 [disk-quota-evaluation.md](disk-quota-evaluation.md) |
| 磁盘用量（reactive） | ⚠️ Available | 运行时工作目录看门狗（扫描 + 整树终止，`disk_limit_hits` → DiskLimitExceeded） |

> 凭据库读拒绝是**附加硬化**，不属于 §9.3 的六态能力模型（
> `PlatformCapabilities` 无对应字段）；它的结论只体现在
> `MacOSProbeReport::read_deny` 与诊断里，不会抬高任何能力项。

## 机制细节（§12.2 验证结果）

- **sandbox-exec / Seatbelt**：Apple 标记废弃，但随 macOS 发行（macOS 26
  实测可用）。探针做功能验证（profile 下**两条落地路径**都可执行 +
  拒绝式写隔离生效）才报告 Available；profile 为**拒绝式 allow-list**（无 `(allow default)`）：
  `file-read*` 全局允许（dyld/framework 不可避免）**减去凭据库 deny-list**
  （见「读路径：定向读拒绝」）、`file-write*` 仅
  workspace（canonical 路径）+ `writable_paths` + `/dev/null`、
  `process-exec*/process-fork/sysctl-read` 允许、网络按策略。
- **诚实边界**：`filesystem.deny_host_paths` 与 `isolate_root` 无法被
  Seatbelt 满足 → prepare 直接拒绝（不会静默降级）。读路径**不做白名单
  收敛**（`allow file-read*` 全局保留），只追加一条凭据库 deny-list——这是
  有意的取舍，评估与数据见
  [macos-read-path-evaluation.md](macos-read-path-evaluation.md)。
- **资源控制**：RLIMIT_AS 在 macOS 上不可用（setrlimit 返回 EINVAL），
  RLIMIT_NPROC 是 per-user 语义（统计无关进程，不可用于单沙盒限制）。
  内存与进程数限制由 **supervisor watchdog**（`nsk-supervisor::watchdog`，
  §7.2）反应式执行：进程数由 kqueue 事件判定、内存由自适应定时器采样，超限即
  `SIGKILL` 整组；击杀作为确定性证据写入 `oom_events` / `pids_limit_hits`
  （§7.4），状态机据此给出 `MemoryLimitExceeded` / `ProcessLimitExceeded`。
- **私有 API**：全部依赖公开 CLI（sandbox-exec）与 libc/libproc 公开调用
  （proc_pid_rusage / proc_listallpids / proc_listchildpids / kqueue），
  符合 §12.2「不依赖未经验证的私有 API」。`NOTE_TRACK` 在 macOS 上
  `ENOTSUP`，故后代由 `NOTE_FORK` + `proc_listchildpids` 显式登记。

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

## 读路径：定向读拒绝（2026-12-01）

Seatbelt 的读维度无法在"跑任意二进制"前提下白名单化（共享缓存 6.2 GB、2232
个私有框架、工具链落在用户目录），因此 profile 继续 `(allow file-read*)`，
**但不再完全放开**：紧随其后追加一条

```sbpl
(deny file-read* (subpath "<home>/.ssh") … (subpath "<home>/Library/Keychains"))
```

SBPL 后出现的规则覆盖先出现的（last-match-wins，Apple 自己的
`application.sb` 就是"宽 allow + 窄 deny"），所以顺序即执行。

- 默认清单见 `crates/nsk-provider-macos/src/read_deny.rs`
  （`.ssh`/`.gnupg`/`.aws`/`.kube`/`.docker`/`.netrc`/`.npmrc`/
  `.git-credentials`/`.config/gh`/`Library/Keychains`），只含"存在即等于
  机密"的位置；不存在的条目跳过，包含 workspace 或 `writable_paths` 的条目
  丢弃并写进诊断。
- 开关：`MacOSProviderConfig::deny_host_credentials`（默认开）、
  `extra_read_deny_paths`（追加）。
- 验证：探针每次做一对正负对照（无 deny 时 `cat` 成功、有 deny 时必须失败），
  通过才报 `read_deny = Available`，否则降级诊断"凭据仍可能可读"；端到端见
  `host_credential_paths_are_not_readable`。
- **这不是 `deny_host_paths`**：未列入的宿主路径依然可读，`deny_host_paths`
  仍被 `prepare` 拒绝。完整评估（为何不做全量白名单、复评触发条件）见
  [macos-read-path-evaluation.md](macos-read-path-evaluation.md)。

## 看门狗：事件驱动 + 无宽限期击杀（2026-12-01）

原实现每 150 ms 睡一次、扫全机 pid 表、再汇总 physical footprint，签核后还要
走 supervisor 的 SIGTERM → 500 ms 宽限 → SIGKILL。超调窗口 ≈ 650 ms，且
"缩短轮询间隔"不可行——单次迭代成本是全 pid 空间扫描。

现在（`nsk-supervisor::watchdog`）：

1. **成员集合事件化**：`EVFILT_PROC` + `NOTE_FORK`/`NOTE_EXIT` 跟踪 leader 与
   每个已发现后代；子进程用 `proc_listchildpids(2)`（O(子进程数)）发现并登记，
   只统计仍在沙盒进程组内的 pid（组才是能被 kill 的对象）。`NOTE_TRACK`
   （内核自动跟踪后代）在 macOS 上返回 `ENOTSUP`（实测），故显式登记。
   成员集每 `reconcile_interval`（默认 1 s）与一次组扫描对账，兜住
   fork+exit 竞争、`EV_ERROR` 与 `setpgid` 逃逸。
2. **内存采样自适应**：kqueue 无内存过滤器，仍用 `EVFILT_TIMER`，但间隔按
   增长率决定——距离上限的预测时间 / 4，夹在
   `near_limit_sample_interval`（默认 3 ms）与 `sample_interval`（默认 10 ms）
   之间；达到上限 75%、"速率未知"、以及进程出生后的 `startup_window`
   （默认 200 ms）内都直接用 3 ms——启动突发对速率估计不可见，粗间隔会让
   快速分配器在两次采样之间越限。
3. **击杀无宽限期**：判定超限即 `killpg(SIGKILL)`，随后才通知 supervisor
   记账（`Terminated(External)` + 证据计数 → `MemoryLimitExceeded` /
   `ProcessLimitExceeded`）。一个已经越限的进程不该再拿到 500 ms 继续申请内存。
4. **后备不丢**：kqueue 建立失败（或 `prefer_polling`）时退回原轮询循环，
   保证能力不变、只是粒度回到 150 ms。

实测（本机 macOS 26.6.2 / arm64，单测与原型脚本）：

| 场景 | 旧（150 ms 轮询 + 宽限） | 新（事件驱动） |
| --- | --- | --- |
| fork 循环 3 ms/子进程，limit = 4 | 峰值 14–22 个进程 | 峰值 5 个（超调 1） |
| 4 MiB 块紧循环（数 GB/s），limit = 96 MiB | 峰值 491 MiB | 峰值 99–136 MiB |

超调下界由采样间隔乘增长率决定（反应式机制的本质），因此文档口径仍是
"reactive / 有超调窗口"，只是窗口从数百毫秒降到个位数毫秒。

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
拒并报 `EPERM`；后备未验证的主机自动跳过）、**凭据库读拒绝**（被 deny 的文件
读不到且内容不泄漏，关闭拒绝后同一读必须成功）。

看门狗的细粒度行为在 `nsk-supervisor/src/watchdog/` 的单测里（不依赖
sandbox，被沙箱包裹的终端里也会跑）：fork 事件驱动发现、pgid 过滤、
成员集对账、超调上界（进程数与内存峰值）、轮询后备仍生效、线程不泄漏。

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
- ~~读路径收敛评估~~：2026-12-01 已完成，见
  [macos-read-path-evaluation.md](macos-read-path-evaluation.md)。结论：**不做
  全量 `file-read` 白名单**（清单随系统/工具链漂移，漏项即全部二进制不可用，
  与"跑任意二进制"冲突），改为落地**定向读拒绝**（凭据库 deny-list，探针
  功能验证 + 端到端正负对照）；`deny_host_paths` 仍 fail-closed。
- ~~看门狗超调窗口收紧~~：2026-12-01 已完成——成员集合改 kqueue 事件驱动、
  内存采样按增长率自适应（3–10 ms，启动期 200 ms 内固定 3 ms）、击杀取消
  SIGTERM 宽限期；实测进程超调 22→5、内存峰值 491→99–136 MiB（96 MiB 上限）。
