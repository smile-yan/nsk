# NSK 待办事项清单

> 梳理自 `docs/development-plan.md`(已知差异与后续项)、各 Provider 文档
> (「后续方向」)与代码现状,截至 2026-11-30(V0.2 三平台 Provider)。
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

来源:[docs/macos-provider.md](docs/macos-provider.md)「后续方向」、
[docs/development-plan.md](docs/development-plan.md) 已知差异第 6 条。

- [ ] **sandbox-exec 替代方案评估**:sandbox-exec 已被 Apple 废弃,
      评估 Endpoint Security / App Sandbox 契约范围作为 PoC 级边界的
      后继机制。
- [ ] **读路径收敛评估**:Seatbelt deny-write 模式下读路径无法按路径
      收敛(`deny_host_paths` fail-closed);白名单化 file-read 需维护
      完整系统路径清单,收益/成本待评估后决定是否实施。
- [ ] **看门狗超调窗口收紧**:内存/进程数限制为看门狗反应式执行,
      收紧方案:更短轮询间隔 / kqueue 事件驱动。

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
第 1、2、4 条。

- [ ] **守护进程式远程 cancel**:当前 `cancel` 仅单进程 CLI 内实现
      (`run` 期间 Ctrl-C → SIGINT → cancel);跨进程/远程取消需要
      守护进程与注册表,超出第一阶段范围。
- [ ] **跨进程注册表**:当前 `inspect` 只能读取 `run --json` 的结果
      文档;若支持守护进程模式需一并设计跨进程运行状态注册表。
- [ ] **磁盘硬配额**:当前无强制机制,仅有咨询性扫描(NSK4000 诊断);
      评估是否引入配额机制(如 Windows disk quota / Linux project
      quota)或维持咨询性。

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
- 代码中无 TODO/FIXME/XXX 注释残留(已全量 grep 确认),所有待办均
  汇聚在文档层。
- 能力报告原则:以上能力项完成并验证前,Provider 如实上报
  `Unsupported` / `NotConfigured`,策略请求即拒绝(fail-closed,
  §2.4 / §2.6)——**不允许为补齐进度而虚报能力**。
