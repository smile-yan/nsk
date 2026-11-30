# NSK 开发计划与进度（§18）

## Phase 完成状态（2026-11-21）

| Phase | 内容 | 状态 | 交付物 |
| --- | --- | --- | --- |
| 0 | 工程基础（workspace/toolchain/lint/CI） | ✅ 完成 | Cargo workspace、rustfmt/clippy 配置、CI workflow |
| 1 | Core（§5） | ✅ 完成 | 全部核心类型 + 状态机 + 37 单元测试 |
| 2 | Policy Engine（§6） | ✅ 完成 | 校验/规范化/能力匹配（机制阶梯）/EffectivePolicy + 33 测试 |
| 3 | Provider 抽象（§9） | ✅ 完成 | Trait、类型化句柄、supervisor 配置翻译、Mock + 测试 |
| 4 | Workspace Manager（§ Phase 4） | ✅ 完成 | 路径安全、幂等清理、artifact、MountPlan + 24 测试 |
| 5 | Linux Capability Probe（§10.3） | ✅ 完成 | bwrap/namespace/cgroup v2/seccomp 实测探针 |
| 6 | Linux Isolation（§10.4-10.6） | ✅ 完成 | bwrap 参数生成、mount plan、env 隔离 |
| 7 | Resource Controller（§7, §10.7） | ✅ 完成 | cgroup manager（create/limits/metrics/kill/destroy）、用量核算 |
| 8 | Supervisor（§8） | ✅ 完成 | spawn/输出采集/终止/退出收集 + 23 测试 + macOS 看门狗 |
| 9 | Runtime Manager（§14） | ✅ 完成 | SandboxRuntime API、注册表、状态驱动、事件、CleanupManager |
| 10 | Linux MVP（§20 验收） | ✅ 完成 | 端到端隔离测试（Linux CI 验证） |
| 11 | Scheduler（§ Phase 11） | ✅ 完成 | FIFO + 并发预算 + 取消 + 6 测试 |
| 12 | Diagnostics（§15） | ✅ 完成 | 能力报告（CLI doctor/capabilities）、结构化诊断码、tracing 日志 |
| 13 | CLI（§ Phase 13） | ✅ 完成 | doctor/capabilities/run/inspect/cleanup + `--relax-unsupported` |
| 14 | Stability & Security（§16） | ✅ 完成 | 安全/压力/恢复测试矩阵、CI 矩阵 |
| 15 | Windows Provider（§11） | ✅ 完成 | **Job Objects MVP**：CREATE_SUSPENDED→作业分配→恢复、内存/进程数/CPU rate 硬限、UI 限制、整树终止、用量核算；受限令牌 spawn 接线完成（CreateProcessAsUserW + 自管管道 + 句柄继承白名单，探针功能验证后报 Available）；AppContainer profile 创建 + 容器 spawn（PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES）+ §11.5 真实安全验证（探针 + appcontainer_windows 套件：令牌事实/越权写拒绝/授权写允许/loopback 拒绝），fs/network 策略接线前能力保持 Unsupported；windows CI 集成测试 |
| 16 | macOS Provider（§12） | ✅ 完成 | **Seatbelt PoC**：sandbox-exec 拒绝式 profile（workspace 写隔离 + 网络策略 + setuid 拒绝）、探针功能验证、supervisor 看门狗（内存/进程数反应式执行）、macOS 验收测试；macOS CI 覆盖 |
| 17 | 使用示例集（文档/开发体验） | ✅ 完成 | [examples/](../examples/)（`nsk-examples`，workspace 成员）：6 个可运行单文件场景（隔离执行/资源限制/超时/事件/调度/CLI 代码路径）+ 示例目录 README，随 CI 编译与 clippy 检查 |

> Linux 特定路径（bwrap/cgroups/seccomp 运行时行为）的开发机验证为
> **编译验证 + 单元测试**；**运行时验收已由 Linux CI 执行并通过**
> （`.github/workflows/ci.yml` 的 linux-tests job 安装 bubblewrap，执行
> §20.2 隔离验收、§10.8 seccomp 运行时验证与有界压力测试，2026-11-21
> 起全绿）。macOS 路径在本机与 macOS CI **完整运行时验收**；Windows
> 路径在 windows CI 运行时验收。

## 里程碑（§19）

- M1 Core ✅ · M2 Policy ✅ · M3 Provider API ✅ · M4 Workspace ✅
- M5 Linux Isolation ✅ · M6 Resource Controller ✅ · M7 Supervisor ✅
- M8 Linux Kernel MVP ✅（Linux CI 验收通过）
- M9 Scheduler ✅ · M10 Release Candidate ✅
- M11 Windows Provider MVP ✅（windows CI 验收）
- M12 macOS Provider PoC ✅（macOS 本机 + CI 验收）

## 已知差异与后续项

1. CLI `cancel` 子命令：单进程 CLI 中以 SIGINT→cancel 实现（`run` 期间
   Ctrl-C）；守护进程式远程 cancel 超出第一阶段范围。
2. `inspect` 读取 `run --json` 的结果文档（单进程 CLI 无跨进程注册表）。
3. seccomp allowlist：实验性、默认关闭（§10.8）；已完成 x86_64/aarch64
   内核头文件审计与 aarch64 运行时验证（`seccomp_linux` 测试，Linux CI
   对 x86_64 持续执行），其余部署环境启用前仍需按环境验证。
4. 磁盘硬配额：无机制，咨询性扫描（NSK4000 诊断）。
5. Windows：受限令牌 spawn 已接线（2026-11-30，§11.4：
   CreateProcessAsUserW + 自管管道 + PROC_THREAD_ATTRIBUTE_HANDLE_LIST
   继承白名单，探针经真实受限 spawn 功能验证后 privilege_dropping 报
   Available）。AppContainer profile 创建 + 真实安全验证已完成
   （2026-11-30，§11.5：SECURITY_CAPABILITIES 容器 spawn，探针断言
   子进程令牌 TokenIsAppContainer、授权目录写成功（阳性对照）且越权
   写被拒绝；appcontainer_windows CI 套件另断言 loopback 连接拒绝）；
   fs/network 隔离的
   策略接线（能力报告 + 策略执行）为后续项，接线前保持 fail-closed。
6. macOS：sandbox-exec 已被 Apple 废弃（PoC 级边界，探针功能验证）；
   读路径无法按路径收敛（`deny_host_paths` fail-closed）；内存/进程数
   限制为看门狗反应式执行（有超调窗口，诊断明示）。
