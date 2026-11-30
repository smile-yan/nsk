# NSK Windows Provider（§11，Phase 15 交付：Job Objects + 受限令牌 + AppContainer 隔离）

当前状态：**Job Objects + 受限令牌 spawn + AppContainer 文件系统/网络隔离（策略已接线，Windows CI 实测）**。
Windows 没有 namespace / cgroups / POSIX rlimits，按 §11 要求独立设计安全边界：

| 能力 | 状态 | 机制 |
| --- | --- | --- |
| 进程集合限制（资源） | ✅ Available | Job Object memory commit / active process / CPU rate |
| 整树终止 | ✅ Available | TerminateJobObject + KILL_ON_JOB_CLOSE 兜底 |
| 用量核算 | ✅ Available | Job accounting（CPU 时间、IO 计数、峰值内存、进程数） |
| 文件系统隔离 | ✅ Available | AppContainer：按路径授予容器 SID 的 DACL ACE（写作用域另加 Low 完整性标签）；探针实测「授权写成功 + 越权写被拒」（§11.5） |
| 网络隔离 | ✅ Available | AppContainer：零 capability 容器，socket 全拒（含 loopback）；探针实测「容器内 curl 连不通 + 监听器零连接」 |
| rlimits | ❌ Unsupported | 无 POSIX rlimit 机制 |
| privilege_dropping | ✅ Available | CreateProcessAsUserW + DISABLE_MAX_PRIVILEGE 受限令牌 + 自管管道；探针经真实受限 spawn 功能验证（§11.4）。容器沙盒改用低权容器令牌（本身就是 lowbox/低完整性令牌），两者不叠加 |
| AppContainer | ✅ Available | profile 创建 + SECURITY_CAPABILITIES 容器 spawn + §11.5 真实安全验证；能力报告按域独立声明，`prepare`/`spawn`/`cleanup` 已接线 |
| no_new_privileges / seccomp | ❌ Unsupported | 无对应机制 |

## 机制细节

- **无逃逸窗口的 spawn**（§11.3 进程集合管理）：子进程以
  `CREATE_SUSPENDED` 创建 → `AssignProcessToJobObject` → toolhelp 快照
  `ResumeThread`。作业分配发生在第一条指令之前，子进程无法抢先生成
  孤孙进程逃出作业。
- **受限令牌 spawn**（§11.4，`spawn.rs`）：策略请求 `drop_privileges`
  （默认开）时，子进程经 `CreateProcessAsUserW` 以受限主令牌创建
  （DuplicateTokenEx → CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)，
  Win32 仅保留 SeChangeNotifyPrivilege）。三条匿名管道自管
  stdin/stdout/stderr（父端去除继承位），`STARTUPINFOEXW` +
  `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 把句柄继承收敛到恰好三个管道端
  （不泄漏进程内其他可继承句柄）；`CREATE_SUSPENDED` 沿用作业分配的
  无逃逸窗口契约。令牌创建或 spawn 失败即中止执行（fail-closed，
  绝不静默回退到完整权限）。策略关闭 `drop_privileges` 时走原
  std/tokio spawn 路径。
- **AppContainer 边界 + 安全验证**（§11.5，`appcontainer.rs`）：
  `AppContainerProfile` 封装 profile 生命周期（CreateAppContainerProfile
  / 名称确定性 SID 派生 / DeleteAppContainerProfile）；容器 spawn 经
  `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`（空 capability 列表，
  网络与 brokered 资源默认全拒）复用同一套管道 + 句柄继承白名单 +
  CREATE_SUSPENDED 契约（`spawn.rs` 统一 `spawn_inner`）。
  `grant_access` 向目标路径既有 DACL **追加**容器 SID 允许 ACE（绝不
  整体替换），并给写作用域加 Low 完整性标签（容器以 Low IL 运行，默认
  强制策略禁止上写）；`grant_read_access` 只追加只读 ACE，不改标签。
  §11.5 要求隔离边界必须经真实安全测试确认，探针按域分别证明：
  文件系统——一次性 profile、以授权目录为 CWD 的挂起态容器子进程
  （相对文件名写入，避免批处理与引号层），由**父进程**查询子令牌
  TokenIsAppContainer（子进程无法伪造），先要求授权目录写入成功
  （阳性对照）再要求越界写被拒；网络——先要求容器内 `curl.exe --version`
  成功（阳性对照），再要求其 loopback 连接失败（curl 退出码 7 直接拒绝，
  或 28 静默丢包超时）**且**
  监听器零连接。两个域独立报告，失败即对应能力保持 Unsupported
  （fail-closed）。网络半段的 `curl.exe` 由**父进程直接以容器身份拉起**，
  不经 `cmd`：容器内子进程再让 cmd 创建第二个进程会被拒（"Access is
  denied."，退出码 1，2026-11-30 Windows CI 实测，工具可读也一样），
  而同一个镜像由父进程持有容器令牌创建则正常；直连同时让 curl 的真实
  退出码与 stderr 可观测，不被 cmd 的 errorlevel 抹平。
- **策略接线（能力报告 + 执行路径）**：能力报告按域取探针结果
  （`filesystem_isolation` / `network_isolation`）。执行路径上，
  解析后 `applied.isolation.filesystem|network` 为 Available 时：
  `prepare` 以 `nsk.sb.<sandbox-id>` 创建**每个沙盒独享**的 profile，并向
  作用域追加授权——工作区根与 `writable_paths`(工作区 + 策略) 读写、
  `readonly_paths`(工作区 + 策略) 只读、工作目录（若在作用域外）只读、
  可执行文件所在目录（用户路径且非系统目录）只读；`spawn` 走
  `spawn_in_appcontainer` 进入容器（随后仍按既有契约分配 Job Object
  再恢复线程）；`cleanup` 删除 profile（幂等）。profile 创建或任一授权
  失败即中止（fail-closed，绝不在未受约束的进程里执行）。容器子进程
  的环境块携带 `USERPROFILE`/`LOCALAPPDATA`（容器创建需据此派生私有
  存储路径），`TEMP`/`TMP` 指向工作区内的 tmp。
- **限制翻译**（`limits.rs`，跨平台单测）：memory →
  `JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY`
  （commit-charge 语义，超限是子进程内分配失败）；max_processes →
  `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`；cpu_quota →
  `JobObjectCpuRateControlInformation`（硬限，粒度 1%）；
  另有 UI 限制（剪贴板 / 全局原子 / SYSTEMPARAMETERS / EXITWINDOWS /
  HANDLES）作为纵深防御。
- **确定性状态判定（§7.4）**：Job 内存超限不产生内核事件，子进程以
  非零码退出 → `NonZeroExit`（不臆断 OOM）。active process 超限表现为
  子进程创建失败，同理。
- **fail-closed**：AppContainer 边界未验证时，fs/network 隔离请求在
  Policy Engine 即被拒绝（能力快照如实上报 Unsupported）；`isolate_root`
  或非 `Disabled` 的网络策略在 `prepare` 即被拒绝（容器无根重映射、无
  网络 capability）；profile 创建/授权失败即中止；Job Objects 探针失败时
  一切执行被拒绝（内存/进程限制无后备机制）。

## 边界与已知特性（诚实声明）

1. **无根重映射**：`filesystem.isolate_root` 在 `prepare` 被拒绝（
   AppContainer 按路径门控访问，没有容器根）。
2. **无网络 capability**：容器以空 capability 列表创建，因此
   `NetworkPolicy::Disabled` 之外（含 `LoopbackOnly`）在 `prepare` 被拒绝
   ——宁可拒绝，也不谎称「只允许 loopback」。
3. **系统树可读**：`Windows`/`Program Files`/`ProgramData` 对
   `ALL APPLICATION PACKAGES` 默认授予读+执行（任何 Windows 进程都需
   加载器），与 Linux 的 `deny_host_paths` 只放行系统集合同构；用户数据
   路径除非显式授权否则不可达。
4. **授权是机器状态**：写作用域被追加容器 SID 的继承 ACE 并降为 Low
   完整性标签，**不会在 cleanup 时回滚**（工作区通常由内核在 `%TEMP%`
   下创建并随清理删除，故影响面受限）；只读授权仅追加 ACE。
5. **可执行文件位置**：程序位于用户目录时授予其所在目录只读（供加载器
   取同级 DLL）；位于 `%TEMP%`/系统树之外、且祖先目录不允许容器遍历的
   路径可能启动失败——此时报错而非静默降级。
6. **能力与机制分离的诚实性**：Job Objects 不提供 fs/network 隔离
   （§11.3），这两项能力完全由 AppContainer 提供；探针未通过时能力
   回到 Unsupported，策略请求重新 fail-closed。

## CLI 用法（Windows 主机）

```sh
cargo run -p nsk-cli -- doctor --provider windows
cargo run -p nsk-cli -- run --provider windows --relax-unsupported -- cmd /C echo hi
```

（`--relax-unsupported` 摘除 Windows 无法提供的域：process/ipc/uts
namespace，以及仅 namespace 可达的 `isolate_root`/`deny_host_paths`；
fs/network 隔离本身**保留**——AppContainer 真的提供它们。结果
diagnostics 记录全部摘除项。）

## 验收测试

- 跨平台单测：限制翻译、命令行引号/环境块构造（`cmdline.rs`）、probe
  诚实性（非 Windows 主机报告 Unsupported）。
- `crates/nsk-provider-windows/tests/job_windows.rs`（windows CI 运行）：
  作业内执行、整树终止、内存上限阻断大分配、active process 上限阻断
  子进程、用量核算、strict profile 拒绝；受限令牌端到端验证
  （`whoami /priv` 仅剩 SeChangeNotifyPrivilege、关闭 drop_privileges
  时保留完整令牌、stdin/参数经自管管道到达受限子进程）。
- `crates/nsk-provider-windows/tests/appcontainer_windows.rs`（windows CI
  运行）：§11.5 真实安全验证 —— profile 生命周期与 SID 名称确定性、
  容器子进程令牌 TokenIsAppContainer（父进程查询，挂起态无竞争）、
  越权文件写被拒 + 授权目录写成功（阳性对照）、loopback 连接被拒
  （curl 退出码 + 监听器零连接双重断言）；**策略接线端到端**——请求
  fs/network 隔离的沙盒真的跑在容器里（工作区可写、作用域外目录写被拒）。
- 单测（`lib.rs`）：profile 名称规则（≤50 字符 / 字符集 / 沙盒唯一）、
  容器环境块必备键（`LOCALAPPDATA` 等）、`prepare` 为隔离策略创建
  profile 且 cleanup 幂等删除、非隔离策略不创建 profile、
  `isolate_root` 与非 `Disabled` 网络策略被拒绝。

## 后续方向

- JobObjectNotificationLimitInformation 事件（完成端口）驱动的限值判定；
- 写作用域授权的回滚（当前 ACE / Low 标签在 cleanup 后保留）；
- `LoopbackOnly` 支持评估（需 `NetworkIsolationSetAppContainerConfig`
  loopback 豁免，属机器级配置）。
