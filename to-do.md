# NSK 待办事项清单

> 梳理自 `docs/development-plan.md`(已知差异与后续项)、各 Provider 文档
> (「后续方向」)与代码现状,截至 2026-12-01(V0.2 三平台 Provider)。
> 源头均标注,完成后可对照勾销。

## 一、Windows Provider 能力补齐(高优先级)

来源:[docs/windows-provider.md](docs/windows-provider.md)「后续方向」、
[docs/development-plan.md](docs/development-plan.md) 已知差异第 5 条。

- [x] **受限令牌 spawn 接线**:2026-11-30 完成。新增
      `nsk-provider-windows/src/spawn.rs`(CreateProcessAsUserW + 自管
      三管道 + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 句柄继承白名单)与
      `cmdline.rs`(MSVCRT 引号/环境块构造,跨平台单测);supervisor 新增
      `PreSpawnedChild`/`spawn_pre_spawned` 入口(monitor 循环泛化为退出
      未来,kill-on-drop 语义保持)。策略请求 `drop_privileges`(默认开)
      即走受限令牌路径,令牌/spawn 失败 fail-closed;探针经真实受限
      spawn(子进程 exit 0)功能验证后 `privilege_dropping` 报
      `Available`;Windows CI 端到端断言(`whoami /priv` 仅剩
      SeChangeNotifyPrivilege、关闭 drop_privileges 保留完整令牌、
      stdin/参数经管道到达受限子进程)。
- [x] **AppContainer profile 创建 + 实际安全验证(§11.5)**:2026-11-30
      完成。`appcontainer.rs` 新增 `AppContainerProfile`(Create/
      Derive/Delete + 名称确定性 SID)、`grant_access`(既有 DACL 追加
      容器 SID 允许 ACE,绝不整体替换)与 `process_token_is_appcontainer`;
      `spawn.rs` 重构出统一 `spawn_inner` 并新增
      `spawn_in_appcontainer`(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
      空 capability 列表)。§11.5 真实安全验证双层落地:探针每次探测
      创建一次性 profile、挂起态 spawn 容器子进程(以授权目录为 CWD、
      相对文件名写入,避免批处理与引号层),父进程查询子令牌
      TokenIsAppContainer,先要求授权目录写成功(阳性对照)再要求越界
      写被拒;`appcontainer_windows` CI 套件另断言 profile 生命周期/
      SID 稳定性、loopback 连接被拒(curl 退出码 + 监听器零连接双断言)。
      (当时 fs/network 策略接线尚未完成,能力报告保持 `Unsupported`
      fail-closed;该项接线见下一条。)
- [x] **fs/network 隔离落地**:2026-11-30 完成。能力报告:探针改为按域
      独立验证(`verify_appcontainer_boundary`)——文件系统域要求「容器令
      牌 + 授权目录写入成功(阳性对照)+ 越权写被拒」,网络域先要求容器内
      `curl.exe --version` 成功再要求 loopback 连接被拒(curl 退出码 7 直接
      拒绝 / 28 静默丢包超时 +
      监听器零连接),两个域分别决定 `filesystem_isolation` /
      `network_isolation` 是否 `Available`(未通过即 `Unsupported`,
      fail-closed)。网络域的 curl 由父进程直接以容器身份拉起(不经 cmd:
      容器内进程再创建子进程会被拒,退出码 1;直连还能拿到 curl 真实
      退出码与 stderr)。执行路径(`lib.rs`):`applied` 任一隔离域为 Available
      时,`prepare` 以 `nsk.sb.<sandbox-id>` 创建每沙盒独享 profile 并授权
      作用域(工作区根 + writable_paths 读写并降 Low 标签、readonly_paths
      只读、工作目录与可执行文件目录只读),`spawn` 走
      `spawn_in_appcontainer` 进入容器(随后仍分配 Job Object 再恢复),
      `cleanup` 幂等删除 profile;profile 创建/授权失败即中止。
      `isolate_root`(无根重映射)与非 `Disabled` 网络策略(容器零
      capability)在 `prepare` 拒绝。容器环境块补 `USERPROFILE`/
      `LOCALAPPDATA`(容器创建需据此派生私有存储,否则 CreateError 203)。
      测试新增:`appcontainer_windows` 端到端(请求 fs/network 隔离的沙盒
      真的跑在容器里、工作区可写、作用域外写被拒)+ 单测(profile 名称
      规则、容器环境块必备键、prepare 建/删 profile、非隔离不建、两条
      拒绝路径);跨平台单测仍全绿,Windows 目标 `cargo check/clippy
      --target x86_64-pc-windows-msvc` 通过。
- [x] **JobObjectNotificationLimitInformation 事件驱动限值判定**:
      2026-11-30 完成。新增 `nsk-provider-windows/src/limit_events.rs`
      (消息 → 域映射、`LimitCounters`、镜像常量,跨平台单测);`job.rs` 建
      Job 时关联 IO 完成端口(`JOBOBJECT_ASSOCIATE_COMPLETION_PORT`)并注册
      `JobObjectNotificationLimitInformation` job 内存阈值,`nsk-job-limits`
      线程按消息归类(`ACTIVE_PROCESS_LIMIT` → 进程数、
      `JOB_MEMORY_LIMIT`/`PROCESS_MEMORY_LIMIT` → 内存、
      `NOTIFICATION_LIMIT` → 查 `JobObjectLimitViolationInformation`),
      计数经 `observe_usage` 发布为 `ResourceUsage::oom_events`/
      `pids_limit_hits`(运行时据此判定 `MemoryLimitExceeded`/
      `ProcessLimitExceeded`,不再由退出码推断);按 MSDN「只有
      `JobObjectNotificationLimitInformation` 注册的限值消息保证送达」,
      内存域以持久化违约状态(`JobObjectLimitViolationInformation`)为主证据、
      通知消息为即时信号,采集前再非阻塞排空端口,消除「事件 vs 采集」竞争
      与消息被抑制的缺口;端口/阈值注册失败即中止建 Job(fail-closed),
      `close` 用停止包唤醒并 join 监视线程(无残留线程/handle)。测试:5 项
      跨平台单测(分类/记账消息不判定/违约状态饱和/非内存不计)+ Windows
      单测(观测到的 0、无上限为 None)+ `job_windows` 端到端(增量分配 →
      `oom_events >= 1` 且 `MemoryLimitExceeded`;`start /WAIT` 越限 →
      `pids_limit_hits >= 1` 且 `ProcessLimitExceeded`)。进程数域无违约状态
      可查、仅能依赖尽力而为的消息,投递未达时退回 `NonZeroExit`(已在
      windows-provider.md「边界」第 7 条声明)。跨平台 318 项测试、Windows
      目标 `cargo check/clippy --target x86_64-pc-windows-msvc` 通过。

## 二、macOS Provider 后续方向

> ❌ **本节已作废（2026-12-12）**：macOS 支持整体移除——provider crate、supervisor
> 看门狗、进程内 Seatbelt 后备、CLI 选项、CI job 与三份 macOS 评估文档
> （provider / sandbox 后继方案 / 读路径）均已删除；`provider_factory` 在 macOS
> 主机显式拒绝（fail-closed，无回退）。下列条目不再执行，原文见 git 历史。
> 当前平台范围为 **Linux / Windows**，见 [README.md](README.md) 与
> [docs/development-plan.md](docs/development-plan.md)。

原计划与当时的结论（仅存档）：sandbox-exec 替代方案评估（结论：不迁移，Seatbelt
保持 PoC 级边界）；sandbox-exec 消失预案（内联 `sandbox_init` 后备 + 应用后自检）；
读路径收敛（不做全量白名单，改为定向 `file-read` 拒绝 10 条凭据库）；看门狗超调
窗口收紧（kqueue 事件化 + 无宽限期 `killpg`）。

## 三、Linux Provider 收尾

来源:[docs/development-plan.md](docs/development-plan.md) 里程碑 M8、
[docs/linux-provider.md](docs/linux-provider.md)。

- [x] **seccomp allowlist 目标环境验证**:2026-11-30 完成。新增
      `nsk-provider-linux/tests/seccomp_linux.rs` 运行时验证(兼容性 +
      EPERM 拒绝 + strict 击杀,双向断言),aarch64 经本地 Docker 验证、
      x86_64 接入 Linux CI 持续执行;allowlist 经内核头文件双向审计。
      验证中修复三个潜藏缺陷:BPF arch 跳转写反(过滤器等于全拒)、
      bwrap 选项名 `--seccomp-fd` → `--seccomp`、aarch64 表多处编号错误
      (close/chroot/getresuid 等,含误放行 chroot)。默认仍关闭,其余
      部署环境启用前仍需按 §10.8 验证。
- [x] **M8 里程碑 Linux CI 验收确认**:2026-11-30 确认 linux-tests job
      全绿(main @ 18db93b,§20.2 隔离验收 + 有界压力测试),本地 Docker
      (aarch64)复核通过;已摘除 M8 及 M5/M6 的 `*` 标注。(18db93b 为
      当时的 main,其后 main 已推进至 2339094,含 seccomp 启动胶水、
      `pre_open` fd 复用等修复;后续提交的 CI 结论未单独记录。)

## 四、架构性已知差异(第一阶段范围外,按需排期)

来源:[docs/development-plan.md](docs/development-plan.md) 已知差异
第 1、2、4 条。**2026-12-01:三项全部收口**(注册表 + 跨进程取消以「运行期
控制端点 + 取消信箱」实现,明确不引入常驻守护进程;磁盘限额经评估无可用的
非特权目录级硬配额,落地为反应式看门狗)。

- [x] **跨进程注册表**:2026-12-01 完成。新增
      `nsk-runtime/src/run_registry.rs`(每沙盒 `runs/<id>/record.json`,
      同目录临时文件 + rename 原子替换,Unix 上目录 `0700`,未见
      `NSK_STATE_DIR` 时按 `%LOCALAPPDATA%` / `$XDG_STATE_HOME` /
      `~/.local/state` 解析;`schema` 版本不符的记录被忽略而非误读,
      `list` 跳过损坏记录)+ `tracker.rs`(属主侧发布:1 s 心跳、
      状态变化即发、终态记录先于结果公布写盘、写锁防止慢心跳覆盖终态;
      每次 `start` 修剪 24 h 前的终态记录)。CLI 新增 `nsk ps`
      (`--all`/`--json`,默认只列 live/stale)、`nsk inspect --id`
      (运行中亦可读,退出码与 `run` 一致)、支持唯一前缀匹配。旧用法
      `nsk inspect result.json` 不变。设计与限制见
      [docs/run-registry.md](docs/run-registry.md)。
- [x] **远程取消(跨进程,无守护进程)**:2026-12-01 完成。取消表达为运行
      目录里的 `cancel.request` 文件,属主控制循环每 250 ms 轮询,发现后走
      **同一套** `lifecycle::cancel`(token + 进程组 SIGTERM→grace→SIGKILL)、
      写 `NSK5003` 诊断,语义与本地取消一致。**有意不引入常驻守护进程**:
      取消必须由拥有进程树的进程执行(它持有 supervisor/cgroup/Job Object/
      Seatbelt profile 与唯一权威子进程视图),守护进程只会多一个需要被监督
      的生命周期属主,且无法区分「取消」与「崩溃」——结论与取舍写在
      run-registry.md §1。存活判定用**心跳**(1 s 刷新、>5 s 判 stale),
      不做 pid 探活(pid 复用会误伤无关进程);stale 记录拒绝取消并提示
      `nsk cleanup`。`nsk run` 启动即把 id 打到 stderr,`--no-registry`
      退回单进程行为;Ctrl-C 由「直接退出」改为「`runtime.cancel` + 等待
      终态」(旧实现丢弃 future,子进程树可能残留)。测试:
      `nsk-runtime/tests/registry_integration.rs`(心跳、信箱取消、
      终态记录、未启用不写盘、已完成拒绝取消)+ `nsk-cli/tests/
      remote_control.rs`(真实两进程:一处 `run`、另一处 `ps`→`cancel`
      →`inspect --id`,断言退出码 130 与终态记录)。
- [x] **磁盘硬配额 → 评估 + 反应式落地**:2026-12-01 完成。新增
      [docs/disk-quota-evaluation.md](docs/disk-quota-evaluation.md):以
      「非特权 / 目录粒度 / 写入即拒 / 可观测」四条判据逐平台评估——
      Linux 的 cgroup v2 `io` 只有带宽、ext4/XFS project quota 需
      `prjquota` 挂载 + CAP_SYS_ADMIN、`RLIMIT_FSIZE` 是单文件粒度;
      Windows NTFS 配额是「卷 + 用户」、Job Object 无磁盘维度;
      macOS APFS 配额是「卷」粒度、Seatbelt 无容量规则。结论:**没有**
      可用的非特权目录级硬配额,故 `disk_quota` 继续如实报
      `Unsupported`,但磁盘一档不再是「只扫描」:`ResourceCapabilities`
      新增 `disk_watchdog`(各 Provider 探针报 `Available`),策略阶梯把
      disk 限额记为 `Available` + mechanism「workspace usage watchdog」
      并写 `NSK4001` 降级告警;执行侧新增
      `nsk-runtime/src/disk_watchdog.rs`(不跟随符号链接的目录扫描、
      单次 5 万条目预算(超预算只低估不误杀)、间隔随扫描耗时自适应
      200 ms–2 s 且接近 80% 限额时收紧到 500 ms 上限、超限整树终止 +
      `NSK4300` + `LimitExceeded(Disk)`),`ResourceUsage` 新增
      `disk_limit_hits`,`derive_status` 以该证据判定 `DiskLimitExceeded`
      (无证据仍是 `NonZeroExit`,§7.4 不变)。测试:`disk_watchdog` 单测
      (扫描/预算/符号链接/自适应间隔/证据)+
      `nsk-runtime/tests/disk_limit_integration.rs`(24 MiB 写入 vs
      8 MiB 限额 → `DiskLimitExceeded` 且 `disk_limit_hits >= 1`;
      4 MiB 写入 → 正常成功且记录峰值)。反应式超调如实记录(实测
      64 MiB 限额下极快写入在首个采样点已达 160 MiB)。

## 五、文档与工程维护

- [x] **设计书状态同步**:2026-11-30 完成。
      [erust-rust-native-sandbox-kernel.md](erust-rust-native-sandbox-kernel.md)
      头部与 Phase 表由「Phase 0–14 / 226 项测试 / Phase 15-16 fail-closed
      占位」更新为「Phase 0–16 / 305 项测试」,Phase 15/16 标为完成,并加
      「当前进度以 development-plan 为准」的指向;里程碑行同步为 M1–M12。
- [x] **测试数量口径统一**:2026-11-30 完成。实测
      `cargo test --workspace -- --list` 为 **305 项**(含 5 项 `#[ignore]`;
      本机实测 293 通过 / 5 忽略 / 7 项 macOS 用例因本会话自身处于沙箱
      而失败,非代码回归),README「约 270」与设计书「226」均已改为 305。
- [x] **README 状态同步**:2026-11-30 完成。状态段与平台矩阵补上 Windows
      §11.4 受限令牌(`drop_privileges` 默认开)与 §11.5 AppContainer 边界
      验证,并明示 fs/network 策略接线前仍为 Unsupported。
- [x] **测试环境前提补注**:2026-11-30 完成。[docs/testing.md](docs/testing.md)
      的「任何平台都能全绿」改为「常规开发机 / CI runner 可全绿」,并注明
      进程自身被沙箱包裹时 macOS `sandbox_apply` 返回 `EPERM` 导致 Seatbelt
      探针及单测失败(环境约束,非代码回归)。
- [x] **设计书进度块同步至 Phase 18 / 383 项**:2026-12-01 完成。头部由
      「Phase 0–16 / 309 项」更新为「Phase 0–18 / 383 项(含 6 项
      `#[ignore]`)」,Phase 表补 Phase 17(使用示例集)/18(跨进程控制面 +
      磁盘用量档)两行,交付总览的 crate 行数按实测改为 ~28,300 行、
      文档行补 run-registry/两篇 macOS 评估/disk-quota,§18.1 增
      Phase 17/18 小节(标注「里程碑后追加」)、§18.2 Sprint 表增
      Sprint 14+/15+、里程碑行注明 Phase 17/18 不改变 §19 定义,并补
      实现偏差第 8/9 条(示例集为独立 workspace 成员、追加阶段的编号来由)。
- [x] **文档口径复核(全仓)**:2026-12-01 完成。逐篇比对代码与 CI 现状:
      `cargo test --workspace -- --list` 实测 383 项、`#[ignore]` 6 项、
      crates 共 12 个 + `examples` 成员,与 README/testing/development-plan
      一致;顺带修掉两处失真——设计书「309 项 / 21,100 行 / 2 项 Windows
      专属单测」与 README「8 项 Windows 专属单测」(本机口径不计数,已改为
      不写死数字),development-plan 标题日期由 2026-11-21 改为 2026-12-01。

## 六、文档已声明、尚未排期的后续方向

> 2026-12-01 文档复核补齐:以下四项在各 Provider 文档中已明确写为「后续 /
> 若触发才做」,此前未进入本清单。均**非缺陷**,不改变当前能力口径
> (fail-closed 不变),故不排期,列此以便将来对照。

来源:[docs/windows-provider.md](docs/windows-provider.md)「后续方向」。

- [ ] **Windows 写作用域授权回滚**:当前 AppContainer profile 授权给
      workspace/策略作用域的 ACE 与 Low 标签在 `cleanup` 后保留(profile 删除
      不影响目录 ACL),需在 cleanup 中按创建时快照回滚。
- [ ] **Windows `LoopbackOnly` 支持评估**:需
      `NetworkIsolationSetAppContainerConfig` 的 loopback 豁免,属**机器级**
      配置(需管理员),与「沙盒内自足」冲突,先评估再决定是否提供。
- [ ] **Windows 限值事件的运行中介入**:当前限值事件只用于**判定**
      (内存为预防式拒绝、进程数为拒绝创建),不需要运行中击杀;若将来引入
      CPU 时间预算,可用 `JOB_OBJECT_CPU_RATE_CONTROL_NOTIFY` 事件化后按
      同一通道处理。
- [ ] ~~**macOS L1.5:自 re-exec 单线程引导**~~（随 macOS 支持移除作废，2026-12-12）:`sandbox_init` 非
      async-signal-safe,现挂在 fork 后、exec 前的多线程子副本里(钩子不分配,
      但库内部会分配)。若该风险被现实触发,正确解法是先 re-exec 一个
      单线程引导进程、在其中 `sandbox_init` 后再 `exec` 目标,而非加重
      pre-exec 钩子。当前 CLI 优先 + 后备仅在 CLI 缺失时启用,风险可接受。

## 备注

- 2026-11-30 已对照代码与 CI 配置逐条核查:所有 `[x]` 均有对应实现,
  所有 `[ ]` 确实尚未落地(核查同时补齐了第一、三节的现状说明)。
- 2026-11-30 **第一节(Windows Provider 能力补齐)全部完成**:受限令牌
  spawn、AppContainer profile + §11.5 安全验证、fs/network 策略接线、
  完成端口限值事件判定四项均已落地并接入 Windows CI。
- 2026-11-30 fs/network 落地后,Windows 能力矩阵的两项由 `Unsupported`
  变为按探针结果 `Available`;限值判定落地后新增「限值判定(确定性)」一行,
  `docs/windows-provider.md` 的「边界与已知特性」记录了仍在的边界(无根
  重映射、无网络 capability、授权不回滚、系统树默认可读、可执行文件祖先
  目录需容器可遍历、限值事件依赖内核上报、CPU rate 为节流不产生事件)。
- 2026-11-30 **第二节首项完成**:sandbox-exec 替代方案评估落地为独立文档,
  结论为维持 Seatbelt;由评估派生「消失预案」一项(L1 后备),其余两项
  (读路径收敛、看门狗收紧)按原顺序保留。同日**消失预案已落地**(机制基线
  + 进程内 `sandbox_init` 后备 + 应用后自检),第二节余下两项仍待排期。
- 2026-11-30 顺带发现:`prepare` 构造的 diagnostics 目前无处可去
  (`PreparedSandbox` 无 diagnostics 字段,runtime 只收集
  EffectivePolicy/workspace 的诊断),因此「经后备路径生效」目前通过探针
  诊断(`doctor`)、`tracing::warn!` 与计划形态体现;若要进结果文档需让
  `PreparedSandbox` 携带诊断,属独立改动。
- 2026-12-01 **第二节（macOS Provider 后续方向）全部完成**：读路径收敛
  评估落地为独立文档 + 定向读拒绝（凭据库 deny-list，探针正负对照验证）；
  看门狗由 150 ms 全 pid 扫描改为 kqueue 事件驱动 + 自适应采样 + 无宽限期
  击杀，实测进程超调 22→5、内存峰值 491→99–136 MiB。`deny_host_paths`
  与 `isolate_root` 仍 fail-closed，两项能力口径（内存/进程数 = 反应式）
  未变。
- 2026-12-01 测试口径：`cargo test --workspace -- --list` 为 **344 项**
  （含 5 项 `#[ignore]`），README 已由 329 改为 344。本机执行时 6 项
  macOS 探针相关用例失败，原因是本会话进程自身在沙箱内、`sandbox_apply`
  返回 `EPERM`（[docs/testing.md](docs/testing.md) 已记录的环境约束），
  非代码回归；对应成功分支由 macOS CI 覆盖。
- 2026-12-01 **第四节(架构性已知差异)三项全部收口**:跨进程注册表、
  远程取消(以运行注册表 + 取消信箱实现,明确不引入常驻守护进程并记录
  取舍)、磁盘限额(评估 + 看门狗落地,`disk_quota` 仍 `Unsupported`)。
  随之调整 `docs/development-plan.md` 已知差异 1/2/4、架构/生命周期/
  安全模型/测试文档与 README;新增 `docs/run-registry.md`、
  `docs/disk-quota-evaluation.md`。
- 2026-12-01 顺带修复两处与上述改动直接相关的缺陷:**CLI 日志改写到
  stderr**(原先 tracing 写 stdout,`--json` 输出前会被 WARN 行污染,
  任何 JSON 消费者都会解析失败);**CLI `run` 的 Ctrl-C 改为真正取消**
  (原先在 `select!` 中直接返回 130 并丢弃执行 future,子进程树可能残留
  且不会写终态记录)。
- 2026-12-01 测试口径:`cargo test --workspace -- --list` 为 **383 项**
  (含 6 项 `#[ignore]`:压力 5 项 + macOS 后备验证 1 项);本机仍为 6+1 项 macOS 探针相关用例失败(会话自身
  在沙箱内 → `sandbox_apply` 返回 `EPERM`,见
  [docs/testing.md](docs/testing.md)),非代码回归。跨平台 383 项之外,
  `cargo check --workspace --all-targets` 对
  `x86_64-pc-windows-msvc` 与 `x86_64-unknown-linux-gnu` 通过,
  `cargo clippy --workspace --all-targets` 无告警。
- 2026-12-01 **文档层收口(第五节补两项 + 新增第六节)**:设计书进度块由
  Phase 0–16 / 309 项推进到 Phase 0–18 / 383 项,并补 Phase 17/18 章节、
  Sprint 行与实现偏差 8/9;全仓文档口径复核(383 项 / 6 项 `#[ignore]` /
  12 内核 crate + `examples` 成员 / ~28,300 行)与代码一致。第六节把各文档
  已声明但未排期的四项后续方向(Windows 写授权回滚、`LoopbackOnly` 评估、
  限值事件运行中介入、macOS L1.5 自 re-exec 引导)显式列账——都不是缺陷,
  不改变 fail-closed 与能力口径。
- 代码中无 TODO/FIXME/XXX 注释残留(已全量 grep 确认),所有待办均
  汇聚在文档层。
- 能力报告原则:以上能力项完成并验证前,Provider 如实上报
  `Unsupported` / `NotConfigured`,策略请求即拒绝(fail-closed,
  §2.4 / §2.6)——**不允许为补齐进度而虚报能力**。
