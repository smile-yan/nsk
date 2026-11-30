# NSK Windows Provider（§11，Phase 15 交付：Job Objects MVP + 受限令牌 spawn + AppContainer 安全验证）

当前状态：**Job Objects + 受限令牌 spawn + AppContainer 边界安全验证（Windows CI 实测）**。Windows 没有
namespace / cgroups / POSIX rlimits，按 §11 要求独立设计安全边界：

| 能力 | 状态 | 机制 |
| --- | --- | --- |
| 进程集合限制（资源） | ✅ Available | Job Object memory commit / active process / CPU rate |
| 整树终止 | ✅ Available | TerminateJobObject + KILL_ON_JOB_CLOSE 兜底 |
| 用量核算 | ✅ Available | Job accounting（CPU 时间、IO 计数、峰值内存、进程数） |
| 文件系统隔离 | ❌ Unsupported | Job Objects 不提供（§11.3）→ 策略请求即拒绝 |
| 网络隔离 | ❌ Unsupported | Job Objects 不提供（§11.3）→ 策略请求即拒绝 |
| rlimits | ❌ Unsupported | 无 POSIX rlimit 机制 |
| privilege_dropping | ✅ Available | CreateProcessAsUserW + DISABLE_MAX_PRIVILEGE 受限令牌 + 自管管道；探针经真实受限 spawn 功能验证（§11.4） |
| AppContainer | ✅ 边界已验证（能力未接线） | profile 创建 + SECURITY_CAPABILITIES 容器 spawn + §11.5 真实安全验证（令牌事实/越权写拒绝/授权写允许/loopback 拒绝，Windows CI）；fs/network 策略接线前能力报告保持 Unsupported |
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
  整体替换）。§11.5 要求隔离边界必须经真实安全测试确认：探针每次
  探测即创建一次性 profile、以挂起态 spawn 容器子进程（以授权目录为
  CWD、相对文件名写入，避免批处理与引号层），由**父进程**查询子令牌
  TokenIsAppContainer（子进程无法伪造），先要求授权目录写入成功
  （阳性对照）再要求越界写被拒；`appcontainer_windows` CI 套件另断言
  loopback 连接被拒（监听器零连接）。验证失败仅如实记录诊断，
  fs/network 隔离能力在策略接线前保持 Unsupported（fail-closed）。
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
- **fail-closed**：文件系统/网络隔离请求在 Policy Engine 即被拒绝（能力
  快照如实上报 Unsupported）；Job Objects 探针失败时一切执行被拒绝
  （内存/进程限制无后备机制）。

## MVP 边界（诚实声明）

1. **AppContainer 边界已验证、策略未接线**：profile 创建与容器 spawn
   已通过 §11.5 真实安全验证（探针 + CI 套件），但 fs/network 隔离的
   能力报告与策略执行尚未接入，故两项能力仍为 Unsupported。
2. 文件系统/网络隔离落地（复用已验证的 AppContainer 边界）为后续项。

## CLI 用法（Windows 主机）

```sh
cargo run -p nsk-cli -- doctor --provider windows
cargo run -p nsk-cli -- run --provider windows --relax-unsupported -- cmd /C echo hi
```

（`--relax-unsupported` 关闭 Job Objects 无法提供的 fs/network 隔离域；
结果 diagnostics 记录全部降级。）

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
  （curl 退出码 + 监听器零连接双重断言）。

## 后续方向

- fs/network 隔离策略接线：把已验证的 AppContainer 边界接入
  `filesystem_isolation` / `network_isolation` 能力报告与策略执行；
- JobObjectNotificationLimitInformation 事件（完成端口）驱动的限值判定。
