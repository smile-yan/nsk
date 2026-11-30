# NSK 待办事项清单

> 梳理自 `docs/development-plan.md`(已知差异与后续项)、各 Provider 文档
> (「后续方向」)与代码现状,截至 2026-11-21(V0.2 三平台 Provider)。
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
      fs/network 隔离策略接线完成前,能力报告保持 `Unsupported`
      (fail-closed)。
- [ ] **fs/network 隔离落地**:AppContainer 边界已验证(上一条),接入
      `filesystem_isolation` / `network_isolation` 能力报告与策略执行。
- [ ] **JobObjectNotificationLimitInformation 事件驱动限值判定**:
      完成端口事件替代「超限 → 非零退出码」的推断路径,使内存/进程数
      超限产生确定性状态判定(而非 NonZeroExit)。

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
      (aarch64)复核通过;已摘除 M8 及 M5/M6 的 `*` 标注。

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

- [ ] **设计书状态同步**:[erust-rust-native-sandbox-kernel.md](erust-rust-native-sandbox-kernel.md)
      头部与 §Phase 表仍写「Phase 0–14 已实现…226 项测试;Phase 15/16
      为 fail-closed 占位」,与实际进度(Phase 15/16 完成、约 270 项测试)
      不符,需更新或加指向 development-plan 的状态说明。
- [ ] **测试数量口径统一**:README 写「约 270 项测试」,各文档/里程碑
      引用数字需在下次统计后统一。

## 备注

- 代码中无 TODO/FIXME/XXX 注释残留(已全量 grep 确认),所有待办均
  汇聚在文档层。
- 能力报告原则:以上能力项完成并验证前,Provider 如实上报
  `Unsupported` / `NotConfigured`,策略请求即拒绝(fail-closed,
  §2.4 / §2.6)——**不允许为补齐进度而虚报能力**。
