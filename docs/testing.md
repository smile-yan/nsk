# NSK 测试体系（§16）

## 运行

```sh
cargo test --workspace                                   # 常规（Windows 另有 AppContainer 套件）
cargo test -p nsk-runtime --test stress -- --ignored     # 压力（§16.5）
cargo test -p nsk-runtime --test registry_integration    # 跨进程注册表/取消
cargo test -p nsk-runtime --test disk_limit_integration  # 磁盘看门狗（unix）
cargo test -p nsk-cli --test remote_control              # 真实两进程 ps/cancel
NSK_STRESS_ITERS=1000 cargo test -p nsk-runtime --test stress -- --ignored
cargo test -p nsk-provider-linux --test isolation_linux  # Linux 隔离验收（§20.2）
cargo test -p nsk-provider-linux --test seccomp_linux    # Linux seccomp 运行时验证（§10.8）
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
| Security（§16.4） | `nsk-runtime/tests/security_mock.rs`（supervisor 级）+ `nsk-provider-linux/tests/isolation_linux.rs`（Linux 隔离）+ `nsk-provider-windows/tests/job_windows.rs`（Job Objects）+ `appcontainer_windows.rs`（AppContainer fs/network 隔离） | 各平台 CI / 本机 |
| Stress（§16.5） | `nsk-runtime/tests/stress.rs`（`#[ignore]`） | 任意 |
| Recovery（§16.6） | `nsk-runtime/tests/recovery.rs` | 任意 |
| CLI E2E | `nsk-cli/tests`（含 `remote_control.rs`：真实两进程 `ps`/`cancel`/`inspect --id`）+ `nsk-cli` 单元测试 | unix（`sleep`/`/bin/sh`）与任意 |
| 跨进程控制 | `nsk-runtime/tests/registry_integration.rs`（心跳、信箱取消、终态记录、未启用时不写盘） | 任意（mock） |
| 磁盘限额 | `nsk-runtime/tests/disk_limit_integration.rs` + `disk_watchdog` 单测（扫描/预算/符号链接/自适应间隔/证据） | unix（`/bin/sh` + `dd`）与任意 |
| Fixtures | `tests/fixtures/*.sh` | 任意 |

## 重要约定

- **共享 runtime**：所有涉及进程的测试共用一个多线程 tokio runtime
  （`block_on` helper）——SIGCHLD 处理器是进程全局的，每个测试独立 runtime
  会在并行负载下丢失子进程退出通知导致 `Child::wait()` 挂起。
- 安全测试 fixtures 位于 `tests/fixtures/`（fork bomb、memory bomb、
  infinite loop、host path probe、open file bomb）。
- **平台验收测试在无对应机制的主机上自动跳过**（probe 结果驱动），因此在
  Linux / Windows CI runner 上 `cargo test --workspace` 可全绿。
- **支持的平台只有 Linux 与 Windows**：macOS 支持已移除（无 Provider，
  工厂显式拒绝）。在 macOS 主机上运行 `cargo test --workspace` 时，依赖
  沙箱执行的用例会以 `ResourceLimit`/`Spawn` 失败——这是 fail-closed 的
  预期结果，不是代码回归；请在 Linux 主机或 Docker 中验证。
- **注册表测试必须隔离状态目录**：所有涉及运行注册表的测试都把
  `RunRegistry` 指向临时目录（CLI 测试用 `NSK_STATE_DIR`）——注册表默认位于
  每用户状态目录，测试绝不能读写真实用户的 `ps` 视图。
- **跨目标编译检查**：Windows 路径在 Linux 开发机上以
  `cargo check --target x86_64-pc-windows-gnu --workspace --all-targets`
  验证编译与 lint；运行时验收由 windows CI 执行。
- CI（`.github/workflows/ci.yml`）：Linux 全量（含 bwrap 与 seccomp §10.8
  运行时验证）+ Windows provider 测试 + fmt + clippy。
- **非 Linux 开发机上的 Linux 运行时验证**：用 Docker 跑 Linux
  （bwrap 需要创建命名空间与挂载 procfs，Docker 默认 seccomp/masked
  /proc 会拦截，需 `--privileged`）：
  ```sh
  docker run --rm --privileged -v "$PWD":/src -w /src \
    -e CARGO_TARGET_DIR=/tmp/nsk-target rust:latest bash -c \
    "apt-get update -qq && apt-get install -y -qq bubblewrap && \
     cargo test -p nsk-provider-linux --test isolation_linux --test seccomp_linux -- --test-threads=1"
  ```
