# NSK 开发计划与进度（§18）

## Phase 完成状态（2026-12-14）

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
| 8 | Supervisor（§8） | ✅ 完成 | spawn/输出采集/终止/退出收集 + 23 测试 |
| 9 | Runtime Manager（§14） | ✅ 完成 | SandboxRuntime API、注册表、状态驱动、事件、CleanupManager |
| 10 | Linux MVP（§20 验收） | ✅ 完成 | 端到端隔离测试（Linux CI 验证） |
| 11 | Scheduler（§ Phase 11） | ✅ 完成 | FIFO + 并发预算 + 取消 + 6 测试 |
| 12 | Diagnostics（§15） | ✅ 完成 | 能力报告（CLI doctor/capabilities）、结构化诊断码、tracing 日志 |
| 13 | CLI（§ Phase 13） | ✅ 完成 | doctor/capabilities/run/inspect/cleanup + `--relax-unsupported` |
| 14 | Stability & Security（§16） | ✅ 完成 | 安全/压力/恢复测试矩阵、CI 矩阵 |
| 15 | Windows Provider（§11） | ❌ 已移除（2026-12-14） | 曾交付 Job Objects + 受限令牌 + AppContainer 隔离（CREATE_SUSPENDED→作业分配→恢复、内存/进程数/CPU rate 硬限、整树终止、完成端口限值事件）与 windows CI 验收。按维护决策**整体删除**：`nsk-provider-windows` crate（job/token/appcontainer/spawn/cmdline/limits/limit_events/probe 及两套验收测试）、`--provider windows` CLI 选项、CI windows job、`docs/windows-provider.md` 与跨 crate 的 Windows 专用代码路径（`resources.job_objects` 能力项与 Job Object 机制阶梯、`ProcessSpec.creation_flags`、`LOCALAPPDATA` 状态目录）一并移除；`provider_factory` 在 Windows 主机上显式拒绝（fail-closed，无回退）。 |
| 16 | macOS Provider（§12） | ❌ 已移除（2026-12-12） | 曾交付 Seatbelt PoC（sandbox-exec 拒绝式 profile + 进程内 `sandbox_init` 后备 + supervisor 看门狗）。按维护决策**整体删除**：provider crate、看门狗、内联沙盒、CLI 选项、CI job 与相关文档一并移除；`provider_factory` 在 macOS 主机上显式拒绝（fail-closed，无回退）。 |
| 17 | 使用示例集（文档/开发体验） | ✅ 完成 | [examples/](../examples/)（`nsk-examples`，workspace 成员）：6 个可运行单文件场景（隔离执行/资源限制/超时/事件/调度/CLI 代码路径）+ 示例目录 README，随 CI 编译与 clippy 检查 |
| 18 | 跨进程控制面 + 磁盘限额档 | ✅ 完成 | **运行注册表 + 取消信箱**（`nsk-runtime::run_registry` / `tracker`）：每沙盒 `record.json`（原子替换）+ 1 s 心跳 + 250 ms 取消轮询，`nsk ps` / `nsk inspect --id` / `nsk cancel` 跨进程可用，终态记录先于结果公布写盘；**不引入常驻守护进程**。**磁盘**：评估结论为 Linux 无非特权目录级硬配额（[disk-quota-evaluation.md](disk-quota-evaluation.md)），`disk_quota` 保持 `Unsupported`，新增 `disk_watchdog` 能力 + 运行时看门狗（自适应采样 200 ms–2 s、5 万条目预算、超限整树终止、`disk_limit_hits` 证据 → `DiskLimitExceeded`）。|

> Linux 特定路径（bwrap/cgroups/seccomp 运行时行为）的开发机验证为
> **编译验证 + 单元测试**；**运行时验收已由 Linux CI 执行并通过**
> （`.github/workflows/ci.yml` 的 linux-tests job 安装 bubblewrap，执行
> §20.2 隔离验收、§10.8 seccomp 运行时验证与有界压力测试，2026-11-21
> 起全绿）。macOS 与 Windows 支持均已移除（2026-12-12 / 2026-12-14），
> 不再有对应 CI job 与验收。

## 里程碑（§19）

- M1 Core ✅ · M2 Policy ✅ · M3 Provider API ✅ · M4 Workspace ✅
- M5 Linux Isolation ✅ · M6 Resource Controller ✅ · M7 Supervisor ✅
- M8 Linux Kernel MVP ✅（Linux CI 验收通过）
- M9 Scheduler ✅ · M10 Release Candidate ✅
- M11 ~~Windows Provider MVP~~ ❌ 已撤回（2026-12-14，Windows 支持整体移除）
- ~~M12 macOS Provider PoC~~ ❌ 已撤回（2026-12-12，macOS 支持整体移除）

> Phase 17（使用示例集）与 Phase 18（跨进程控制面 + 磁盘用量档）是 M1–M12
> 达成之后追加的工程与能力收口项，不改变 §19 的里程碑定义。

## 已知差异与后续项

1. ~~CLI `cancel` 子命令~~ **已解决（2026-12-01）**：本地 Ctrl-C 之外，
   `nsk cancel <id>` 可取消**任意进程**启动的沙盒。实现为**运行注册表 +
   取消信箱**（属主把记录写到每用户状态目录，请求方投放 `cancel.request`，
   属主轮询后走同一套 `lifecycle::cancel`）。**有意不引入常驻守护进程**：
   取消必须由拥有进程树的进程执行，守护进程只会多一个需要被监督的生命周期
   属主，且无法区分「取消」与「崩溃」。设计与限制见
   [run-registry.md](run-registry.md)。
2. ~~`inspect` 只读结果文档~~ **已解决（2026-12-01）**：`nsk inspect --id <id>`
   读取注册表记录（运行中亦可读，退出码与 `run` 一致）；`nsk ps` 列出
   存活/陈旧/已完成的运行。仍保留 `nsk inspect result.json` 旧用法。
   「提交后进程退出、沙盒继续运行」需要守护进程 + 输出落盘 + 重连，属独立
   特性，未纳入本次范围。
3. seccomp allowlist：实验性、默认关闭（§10.8）；已完成 x86_64/aarch64
   内核头文件审计与 aarch64 运行时验证（`seccomp_linux` 测试，Linux CI
   对 x86_64 持续执行），其余部署环境启用前仍需按环境验证。
4. ~~磁盘硬配额：无机制，咨询性扫描（NSK4000 诊断）~~ **已评估并收口
   （2026-12-01）**：`disk_quota` 仍为 `Unsupported`（Linux 无非特权的
   目录级硬配额，事实与判据见 [disk-quota-evaluation.md](disk-quota-evaluation.md)），
   但磁盘一档不再是「只扫描」——新增 `disk_watchdog` 能力与运行时看门狗：
   工作目录用量自适应采样（200 ms–2 s，接近限额收紧到 500 ms）、5 万条目
   预算（超预算只低估不误杀）、超限整树终止并写 `NSK4300`，状态由
   `disk_limit_hits` 证据判定为 `DiskLimitExceeded`。反应式超调窗口如实声明
   （实测 64 MiB 限额、极快写入时首个采样点 160 MiB 才击杀）。
5. **Windows：支持已整体移除（2026-12-14）。** 原 Job Objects MVP（受限令牌
   spawn、AppContainer fs/network 隔离、完成端口限值事件判定）连同
   `nsk-provider-windows` crate、两套验收测试、`--provider windows` CLI 选项、
   CI job 与 `docs/windows-provider.md` 一并删除；同时剥掉为 Windows 存在的
   跨 crate 代码路径（`resources.job_objects` 能力项与 Job Object 机制阶梯、
   `ProcessSpec.creation_flags`、`LOCALAPPDATA` 状态目录、`cfg(windows)`
   分支）。`nsk-runtime::provider_factory` 在该平台返回显式错误，绝不降级为
   普通进程。平台机制（Jobs/AppContainer）与 OJ 生产级隔离的差距是机制性的，
   维护成本不匹配，故彻底放弃。
6. **macOS：支持已整体移除（2026-12-12）。** 原 Seatbelt PoC（sandbox-exec
   拒绝式 profile、进程内 `sandbox_init` 后备、kqueue 看门狗）连同 provider
   crate、能力口径、CLI 选项、CI job 与三份评估文档一并删除；
   `nsk-runtime::provider_factory` 在该平台返回显式错误，绝不降级为普通进程。
   历史背景：sandbox-exec 早已被 Apple 标记废弃，内存/进程数只能靠反应式
   看门狗（存在超调窗口），PoC 边界强度与维护成本不匹配，故彻底放弃。
