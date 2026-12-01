# NSK 开发计划与进度（§18）

## Phase 完成状态（2026-12-01）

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
| 15 | Windows Provider（§11） | ✅ 完成 | **Job Objects + 受限令牌 + AppContainer 隔离**：CREATE_SUSPENDED→作业分配→恢复、内存/进程数/CPU rate 硬限、UI 限制、整树终止、用量核算、完成端口限值事件（`oom_events`/`pids_limit_hits` → 确定性判定）；受限令牌 spawn（CreateProcessAsUserW + 自管管道 + 句柄继承白名单，探针功能验证后报 Available）；AppContainer profile + 容器 spawn（PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES）+ §11.5 真实安全验证（探针按域证明 fs 越权写拒绝/授权写允许与 network loopback 拒绝，`appcontainer_windows` 套件复核）；**fs/network 策略已接线**（能力按域声明、prepare 建 profile 并授权作用域、spawn 进容器、cleanup 删 profile）；windows CI 集成测试 |
| 16 | macOS Provider（§12） | ✅ 完成 | **Seatbelt PoC**：sandbox-exec 拒绝式 profile（workspace 写隔离 + 网络策略 + setuid 拒绝 + 凭据库读拒绝）、探针功能验证（含读拒绝正负对照）、机制守门 + 进程内 `sandbox_init` 后备、supervisor 看门狗（kqueue 事件驱动 + 自适应采样 + 无宽限期击杀，内存/进程数反应式执行）、macOS 验收测试；macOS CI 覆盖 |
| 17 | 使用示例集（文档/开发体验） | ✅ 完成 | [examples/](../examples/)（`nsk-examples`，workspace 成员）：6 个可运行单文件场景（隔离执行/资源限制/超时/事件/调度/CLI 代码路径）+ 示例目录 README，随 CI 编译与 clippy 检查 |
| 18 | 跨进程控制面 + 磁盘限额档 | ✅ 完成 | **运行注册表 + 取消信箱**（`nsk-runtime::run_registry` / `tracker`）：每沙盒 `record.json`（原子替换）+ 1 s 心跳 + 250 ms 取消轮询，`nsk ps` / `nsk inspect --id` / `nsk cancel` 跨进程可用，终态记录先于结果公布写盘；**不引入常驻守护进程**。**磁盘**：评估结论为三平台均无非特权目录级硬配额（[disk-quota-evaluation.md](disk-quota-evaluation.md)），`disk_quota` 保持 `Unsupported`，新增 `disk_watchdog` 能力 + 运行时看门狗（自适应采样 200 ms–2 s、5 万条目预算、超限整树终止、`disk_limit_hits` 证据 → `DiskLimitExceeded`）。|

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
   （2026-12-01）**：`disk_quota` 仍为 `Unsupported`（三平台都无非特权的
   目录级硬配额，事实与判据见 [disk-quota-evaluation.md](disk-quota-evaluation.md)），
   但磁盘一档不再是「只扫描」——新增 `disk_watchdog` 能力与运行时看门狗：
   工作目录用量自适应采样（200 ms–2 s，接近限额收紧到 500 ms）、5 万条目
   预算（超预算只低估不误杀）、超限整树终止并写 `NSK4300`，状态由
   `disk_limit_hits` 证据判定为 `DiskLimitExceeded`。反应式超调窗口如实声明
   （实测 64 MiB 限额、极快写入时首个采样点 160 MiB 才击杀）。
5. Windows：受限令牌 spawn 已接线（§11.4：CreateProcessAsUserW +
   自管管道 + PROC_THREAD_ATTRIBUTE_HANDLE_LIST 继承白名单，探针经真实
   受限 spawn 功能验证后 privilege_dropping 报 Available）。
   AppContainer 文件系统/网络隔离已接线（2026-11-30，§11.5）：
   探针按域证明边界（fs：容器令牌 + 授权写成功 + 越权写拒绝；network：
   容器内 curl 连不通 + 监听器零连接），能力报告按域声明
   `filesystem_isolation`/`network_isolation`；执行路径上 prepare 创建
   每沙盒独享 profile 并授权工作区/策略作用域、spawn 进入容器、cleanup
   删除 profile。限值判定已事件化（2026-11-30，§7.4）：Job 关联 IO 完成
   端口并注册 `JobObjectNotificationLimitInformation` 阈值，内存/进程数
   超限由内核事件（+ 持久化违约状态）确定性归类为 `MemoryLimitExceeded` /
   `ProcessLimitExceeded`，不再由非零退出码推断。已知边界：无根重映射
   （`isolate_root` 拒绝）、无网络
   capability（`Disabled` 之外拒绝）、写作用域 ACE + Low 标签不回滚、
   系统树对 ALL APPLICATION PACKAGES 默认可读、CPU rate 为节流不产生
   限值事件。
6. macOS：sandbox-exec 已被 Apple 废弃（PoC 级边界，探针功能验证）；
   内存/进程数限制为看门狗反应式执行（诊断明示）。替代机制已评估
   （[macos-sandbox-alternative-evaluation.md](macos-sandbox-alternative-evaluation.md)，
   2026-11-30）：App Sandbox 不适用、Endpoint Security 仅列需 root +
   Apple entitlement 的 L2 预案、虚拟化归强隔离档，故**维持 Seatbelt**；
   机制移除/语义变化由探针断言触发 fail-closed。评估派生的 L1 已落地
   （2026-11-30）：探针每次记录机制基线（存在性/平台签名/OS 版本），并
   同时功能验证一条进程内后备路径（pre-exec 直调 `sandbox_init` + 内联
   SBPL，应用后以越权金丝雀自检，失败即中止），仅在 CLI 不可用时启用并
   在诊断中标注「未经文档化」；已知约束见
   [macos-provider.md](macos-provider.md)。
   读路径与看门狗两项已收口（2026-12-01）。**读路径**：全量
   `file-read` 白名单经评估不实施（清单随系统/工具链漂移，漏项即全部
   二进制不可用），改为**定向读拒绝**——全局 `file-read*` 之后追加一条
   凭据库 `deny`（固定 10 条：`.ssh`/`.aws`/`Library/Keychains` 等），
   探针做正负对照功能验证、端到端有正负对照测试；`filesystem.deny_host_paths`
   （未列出宿主路径不可达）在 macOS 上**仍 fail-closed**，能力口径不变；
   评估见 [macos-read-path-evaluation.md](macos-read-path-evaluation.md)。
   **看门狗**：成员集合改 kqueue `NOTE_FORK`/`NOTE_EXIT` 事件驱动、
   内存采样按增长率自适应（3–10 ms，启动期 200 ms 内固定 3 ms）、击杀取消
   SIGTERM 宽限期。实测进程超调 22→5 个（limit 4）、内存峰值
   491→99–136 MiB（limit 96 MiB）；
   仍属反应式机制，超调下界为「采样间隔 × 增长率」，能力报告保持
   `⚠️ reactive`。
