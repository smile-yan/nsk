# NSK 生命周期

**设计书 §4（核心执行模型）与 §8（Supervisor）的实施说明**

## 状态机

```
Created → Validating → Preparing → Ready → Starting → Running
    │            │            │                   │
    └────────────┴────────────┴→ Failed           ↓
                                                  Terminating
Running → Collecting → Cleaning → Completed
                                   ↑
Failed → Cleaning ─────────────────┘
```

- 合法转换表见 `nsk-core::state::SandboxState::can_transition_to`；
- 只有 Runtime Manager 能变更状态（§4.3）；
- `Failed` 仍可进入 `Cleaning`——内部错误不豁免清理；
- `Completed` 是唯一完全终态。

## Runtime 编排（Phase 9）

`create`（Created→Validating→Preparing→Ready）:
1. 规范化+校验+能力匹配（Policy Engine）；
2. Workspace 准备（创建/校验，kernel_created 标记）；
3. Provider `prepare`（隔离环境 + ExecutionPlan）。

`start`（Ready→Starting→Running）:
1. 配置了运行注册表时，先发布 `Starting` 记录并启动属主控制循环
   （心跳 1 s / 取消轮询 250 ms，见 [run-registry.md](run-registry.md)）；
2. Provider `spawn`（supervisor 拉起进程，Linux 上 attach cgroup）；
3. 事件桥启动（SupervisorEvent → SandboxEvent）；
4. 磁盘用量看门狗启动（工作目录采样，超限整树终止，见
   [disk-quota-evaluation.md](disk-quota-evaluation.md)）；
5. 驱动任务 `drive_to_completion` 启动。

`wait`：订阅 per-entry watch 通道，多消费者安全。

`cancel`：进程组 SIGTERM→(grace)→SIGKILL；cgroup.kill 优先。跨进程路径
（`nsk cancel <id>`）由属主控制循环发现 `cancel.request` 后调用同一个
`lifecycle::cancel`，语义与本地取消完全一致（`Cancelled` + `NSK5003` 诊断 +
隔离拆除 + workspace 清理）。

`drive_to_completion` 在公布结果**之前**先发布终态记录：CLI 看到结果就会
退出，若顺序相反会死在 rename 之前，留下永远「running」的记录。

`cleanup`：provider 资源（cgroup destroy）→ workspace（仅内核创建的）→ 标记完成。幂等，失败可重试。

## 结果推导（Collecting）

Supervisor outcome + provider 用量 → 依据可靠证据映射 SandboxStatus（详见
docs/security-model.md 的证据分级表）。

## Supervisor 终止矩阵（§8.4）

| 触发 | 行为 |
| --- | --- |
| 正常退出 | 退出码收集 + 进程组清扫（孤儿/守护进程） |
| wall-time 超时 | SIGTERM→grace→SIGKILL（组） |
| cancel | 同上，状态 Cancelled |
| 输出超限 | 同上，状态 OutputLimitExceeded |
| SIGXCPU/SIGXFSZ | 确定性映射 CpuLimitExceeded / DiskLimitExceeded（单文件维度） |
| cgroup OOM / pids max | 确定性映射 Memory/ProcessLimitExceeded |
| 工作目录用量超限 | 看门狗整树终止 → `disk_limit_hits > 0` → DiskLimitExceeded |
| 注册表取消请求 | 同 cancel，附加 `NSK5003`（跨进程来源可审计） |

## 事件流（§14.4）

有界 broadcast（1024）。事件：Created/Preparing/Ready/Started/Stdout/Stderr/
ResourceUsage/LimitExceeded/Terminating/Exited/CleanupCompleted。
滞后订阅者收到 `Lagged`，绝不阻塞内核。
