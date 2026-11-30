# NSK 待办事项清单

> 梳理自 `docs/development-plan.md`(已知差异与后续项)、各 Provider 文档
> (「后续方向」)与代码现状,截至 2026-11-21(V0.2 三平台 Provider)。
> 源头均标注,完成后可对照勾销。

## 一、Windows Provider 能力补齐(高优先级)

来源:[docs/windows-provider.md](docs/windows-provider.md)「后续方向」、
[docs/development-plan.md](docs/development-plan.md) 已知差异第 5 条。

- [ ] **受限令牌 spawn 接线**:`token.rs` 机制已实现并实测
      (DuplicateTokenEx → CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)),
      需完成 `CreateProcessAsUserW` + 自管管道的 spawn 路径;完成后
      `privilege_dropping` 从 `NotConfigured` 升级为 `Available`。
- [ ] **AppContainer profile 创建 + 实际安全验证(§11.5)**:当前仅 PoC
      检测(`appcontainer.rs`:in_appcontainer / caller_elevated)。
      设计书要求隔离边界必须通过真实安全测试后才可声明,验证通过前
      能力报告保持 `Unsupported`(fail-closed)。
- [ ] **fs/network 隔离落地**:依赖上一条;AppContainer 验证通过后接入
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
