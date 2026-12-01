# NSK 测试体系（§16）

顶层目录只保留共享 fixtures；真正的测试位于各 crate 的 `tests/` 目录。完整分层
与约定见 [docs/testing.md](../docs/testing.md)。

| 目录 / 文件 | 内容 | 运行环境 |
| --- | --- | --- |
| `fixtures/` | 安全测试用的攻击脚本（fork bomb、memory bomb、infinite loop、host-path probe、open-file bomb） | 任意 |
| `crates/nsk-core` / `nsk-policy` / `nsk-resource` / `nsk-workspace` / `nsk-scheduler` 单元测试 | 类型、策略、路径安全、限额转换、调度 | 任意 |
| `crates/nsk-supervisor/tests` + `src/watchdog` 单测 | 进程监管器（spawn/输出/终止/rlimit）+ 看门狗（kqueue 成员跟踪、对账、超调上界、轮询后备） | Unix |
| `crates/nsk-runtime/tests/integration_lifecycle.rs` | 完整生命周期集成（§16.3） | 任意（mock provider） |
| `crates/nsk-runtime/tests/security_mock.rs` | supervisor 级安全测试（§16.4 子集） | Unix |
| `crates/nsk-runtime/tests/stress.rs` | 压力测试（§16.5，`#[ignore]`，用 `--ignored` 运行） | 任意 |
| `crates/nsk-runtime/tests/recovery.rs` | 恢复测试（§16.6） | 任意 |
| `crates/nsk-runtime/tests/registry_integration.rs` | 跨进程运行注册表与取消信箱（心跳、信箱取消、终态记录、未启用不写盘） | 任意（mock） |
| `crates/nsk-runtime/tests/disk_limit_integration.rs` + `disk_watchdog` 单测 | 磁盘用量看门狗（超限判定、峰值记录、扫描预算、符号链接） | Unix |
| `crates/nsk-provider-linux/tests/isolation_linux.rs` | 真实 OS 隔离安全测试（§20.2） | Linux + bubblewrap |
| `crates/nsk-provider-linux/tests/seccomp_linux.rs` | seccomp allowlist 运行时验证（§10.8，默认关闭） | Linux |
| `crates/nsk-provider-macos/tests/isolation_macos.rs` | Seatbelt 验收（含 L1 内联后备等价性、凭据库读拒绝正负对照） | macOS |
| `crates/nsk-provider-windows/tests/job_windows.rs` | Job Object 资源限制与完成端口限值事件判定 | Windows |
| `crates/nsk-provider-windows/tests/appcontainer_windows.rs` | AppContainer 隔离验收（fs/network 边界、profile 生命周期） | Windows |
| `crates/nsk-cli/tests` | CLI 端到端（含 `remote_control.rs`：真实两进程 `ps`/`cancel`/`inspect --id`） | Unix / 任意 |

运行方式：

```sh
cargo test --workspace                                   # 常规测试（约 383 项）
cargo test -p nsk-runtime --test stress -- --ignored     # 压力测试
NSK_STRESS_ITERS=1000 cargo test -p nsk-runtime --test stress -- --ignored
cargo test -p nsk-runtime --test registry_integration    # 跨进程注册表 / 取消信箱
cargo test -p nsk-cli --test remote_control              # 真实两进程 ps / cancel
cargo test -p nsk-provider-linux --test isolation_linux  # Linux 隔离验收
cargo test -p nsk-provider-macos --test isolation_macos  # macOS Seatbelt 验收
cargo test -p nsk-provider-windows --test appcontainer_windows  # Windows 容器验收
```

> 平台验收用例由探针结果驱动：无对应机制的主机自动跳过，因此常规开发机 /
> CI runner 上 `cargo test --workspace` 可全绿。例外是「进程自身已被沙箱
> 包裹」的环境（macOS 上 `sandbox_apply` 返回 `EPERM`），此时 Seatbelt 相关
> 用例如实失败——环境约束而非代码回归，详见 [docs/testing.md](../docs/testing.md)。
