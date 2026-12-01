# NSK 测试体系（§16）

## 运行

```sh
cargo test --workspace                                   # 常规（约 344 项；Windows 另有 AppContainer 套件）
cargo test -p nsk-runtime --test stress -- --ignored     # 压力（§16.5）
NSK_STRESS_ITERS=1000 cargo test -p nsk-runtime --test stress -- --ignored
cargo test -p nsk-provider-linux --test isolation_linux  # Linux 隔离验收（§20.2）
cargo test -p nsk-provider-linux --test seccomp_linux    # Linux seccomp 运行时验证（§10.8）
cargo test -p nsk-provider-macos --test isolation_macos  # macOS Seatbelt 验收
cargo test -p nsk-provider-windows --test job_windows    # Windows Job Object 验收
cargo test -p nsk-provider-windows --test appcontainer_windows  # Windows AppContainer 隔离验收
cargo clippy --workspace --all-targets -- -D warnings    # lint
cargo fmt --all --check                                  # 格式
```

## 分层

| 层 | 位置 | 环境 |
| --- | --- | --- |
| Unit（§16.2） | 各 crate `#[cfg(test)]` | 任意 |
| Integration（§16.3） | `nsk-runtime/tests/integration_lifecycle.rs` | mock，任意 |
| Security（§16.4） | `nsk-runtime/tests/security_mock.rs`（supervisor 级）+ `nsk-provider-linux/tests/isolation_linux.rs`（Linux 隔离）+ `nsk-provider-macos/tests/isolation_macos.rs`（Seatbelt，含 L1 内联后备等价性、凭据库读拒绝正负对照）+ `nsk-provider-windows/tests/job_windows.rs`（Job Objects）+ `appcontainer_windows.rs`（AppContainer fs/network 隔离） | 各平台 CI / 本机 |
| Stress（§16.5） | `nsk-runtime/tests/stress.rs`（`#[ignore]`） | 任意 |
| Recovery（§16.6） | `nsk-runtime/tests/recovery.rs` | 任意 |
| CLI E2E | `nsk-cli/tests` + `nsk-cli` 单元测试 | 任意 |
| Fixtures | `tests/fixtures/*.sh` | 任意 |

## 重要约定

- **共享 runtime**：所有涉及进程的测试共用一个多线程 tokio runtime
  （`block_on` helper）——SIGCHLD 处理器是进程全局的，每个测试独立 runtime
  会在并行负载下丢失子进程退出通知导致 `Child::wait()` 挂起。
- 安全测试 fixtures 位于 `tests/fixtures/`（fork bomb、memory bomb、
  infinite loop、host path probe、open file bomb）。
- **平台验收测试在无对应机制的主机上自动跳过**（probe 结果驱动），因此
  在常规开发机 / CI runner 上 `cargo test --workspace` 可全绿。**例外**：
  进程自身已被沙箱包裹时（如由沙箱化终端或代理发起），macOS 上
  `sandbox_apply` 返回 `EPERM`，Seatbelt 探针如实报 `Failed` 并连带其
  单测失败——这是环境约束而非代码回归，需在未被沙箱包裹的终端或 CI 复跑。
  该环境下 **L1 内联后备**（pre-exec `sandbox_init`）同样无法验证，其用例
  按探针结果自动跳过；后备的**成功**分支只在能真正应用沙箱的主机（macOS
  CI / 常规开发机）上被 `inline_fallback_enforces_the_same_boundary` 覆盖。
  凭据库读拒绝的端到端用例同属此类（跳过）。**不受该约束影响的是看门狗**：
  `nsk-supervisor` 的 `watchdog::*` 用例直接管普通进程（kqueue 事件、成员
  跟踪、超调上界），在被沙箱包裹的终端里同样会跑并应通过。
- **跨目标编译检查**：Windows 路径在 macOS/Linux 开发机上以
  `cargo check --target x86_64-pc-windows-gnu --workspace --all-targets`
  验证编译与 lint；运行时验收由 windows CI 执行。
- CI（`.github/workflows/ci.yml`）：Linux 全量（含 bwrap 与 seccomp §10.8
  运行时验证）+ macOS 全量（含 Seatbelt 验收）+ Windows provider 测试 +
  fmt + clippy。
- **macOS 开发机上的 Linux 运行时验证**：用 Docker 跑 aarch64 Linux
  （bwrap 需要创建命名空间与挂载 procfs，Docker 默认 seccomp/masked
  /proc 会拦截，需 `--privileged`）：
  ```sh
  docker run --rm --privileged -v "$PWD":/src -w /src \
    -e CARGO_TARGET_DIR=/tmp/nsk-target rust:latest bash -c \
    "apt-get update -qq && apt-get install -y -qq bubblewrap && \
     cargo test -p nsk-provider-linux --test isolation_linux --test seccomp_linux -- --test-threads=1"
  ```
