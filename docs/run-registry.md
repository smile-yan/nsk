# 跨进程运行注册表与远程取消

**对应待办：** to-do.md 第四节「守护进程式远程 cancel」「跨进程注册表」；
**代码：** `crates/nsk-runtime/src/run_registry.rs`（持久化）、
`crates/nsk-runtime/src/tracker.rs`（属主侧发布/心跳/取消监听）、
`crates/nsk-cli/src/control.rs`（`ps` / `cancel` / `inspect --id`）。

第一阶段（Phase 0–16）里，一个沙盒的全部状态都活在**执行它的那个进程**内：
`cancel` 只能靠同一进程的 Ctrl-C，`inspect` 只能重读 `run --json` 的结果文档。
本文说明如何在不引入常驻守护进程的前提下，让**另一个进程**看到并取消正在运行
的沙盒。

---

## 1. 为什么不引入常驻守护进程

取消必须由**拥有进程树的那个进程**执行：它持有 supervisor、cgroup / Job
Object / Seatbelt profile，以及唯一权威的子进程视图。把沙盒交给守护进程意味着：

- 守护进程的 `kill` 与属主自己的清理竞争，且无法区分「取消」与「崩溃」；
- 多出一个需要被监督的生命周期属主（它的崩溃就是全量沙盒泄漏）；
- 仍要把控制权交回属主才能走完隔离拆除与 workspace 清理。

所以采用**每沙盒一个属主 + 文件化控制面**：

| 需求 | 实现 |
| --- | --- |
| 别处能看见 | 属主把 `record.json` 写到公共状态目录，并按心跳刷新 |
| 别处能取消 | 请求方把 `cancel.request` 放进该沙盒的运行目录，属主轮询到后走**正常生命周期**取消 |

只有一个属主，语义与本地取消完全一致（`Cancelled` 状态、`NSK5003` 诊断、
隔离拆除、workspace 清理都照旧）。

## 2. 目录布局

```
$NSK_STATE_DIR/                     # 未设置时取每用户默认位置
└── runs/
    └── <sandbox-id>/
        ├── record.json             # 原子替换：tmp 写入 + rename
        └── cancel.request          # 取消请求（存在即请求）
```

默认位置（`default_state_dir()`）：

| 平台 | 路径 |
| --- | --- |
| 所有平台 | `$NSK_STATE_DIR`（最高优先级，测试与多实例隔离都靠它） |
| Windows | `%LOCALAPPDATA%\nsk\run` |
| 其它 | `$XDG_STATE_HOME/nsk/run` → `$HOME/.local/state/nsk/run` → `<tmp>/nsk-run` |

Unix 上目录以 `0700` 创建（记录描述的是**当前用户**的进程，取消权限也只能属于
该用户）；记录文件写入是「同目录临时文件 + rename」，读者永远不会看到半截
JSON。被杀在 rename 之前的临时文件由 `prune_terminal` 顺手清理。

## 3. 记录内容

| 字段 | 含义 |
| --- | --- |
| `schema` | 布局版本（当前 1）；版本不符的记录被**忽略**而不是误读 |
| `id` | 沙盒 id（UUID） |
| `pid` | 沙盒内程序的 pid（进程存在前为 0） |
| `owner_pid` | 属主进程 pid——仅作展示；取消**不**通过 `kill` 走 |
| `provider` / `command` | Provider 名与命令行摘要（≤160 字符） |
| `state` / `status` / `exit_code` | 生命周期状态、最终状态、退出码 |
| `created_at_ms` / `updated_at_ms` / `heartbeat_ms` | 墙钟毫秒；跨进程只可比较墙钟 |
| `workspace` | 工作目录（便于人工定位/清理） |
| `cancel_requested` | 属主已观察到取消请求 |
| `usage` | 结束时写入的用量（含 `disk_usage_bytes` / `disk_limit_hits`） |
| `diagnostics` | 结果诊断（与结果文档一致） |

## 4. 存活判定：心跳，而不是 pid

- 属主侧控制循环 250 ms 一轮：检查取消请求、状态变化，最多每 1 s 刷新一次
  心跳；
- 读者侧：非终态记录若 `now - heartbeat_ms > 5 s` 判为 **stale**
  （属主死亡或被冻结），`ps` 直接标出来，`cancel` 拒绝执行并提示
  `nsk cleanup`。

不使用 `kill(pid, 0)` 之类探活：pid 会被复用，误判的代价是「把取消/清理发给
一个无关进程」。心跳是唯一不需要额外权限、跨平台一致的存活信号；代价是被
`SIGSTOP` 冻结的属主会被判为 stale（此时它确实也无法响应取消）。

## 5. 取消时序

```
nsk cancel <id>               属主进程（控制循环，250 ms）
────────────────              ─────────────────────────────
read record.json  ──────────► record 存在、非终态、心跳新鲜
write cancel.request ───────► 下一轮轮询看到该文件
                              写 NSK5003 诊断 → lifecycle::cancel()
                              （token + 进程组 SIGTERM → grace → SIGKILL）
poll record.json …
                              状态终态：清理隔离/workspace → 发布终态记录
看到 completed/cancelled ◄───
打印结果，按 run 的口径给退出码（Cancelled = 130）
```

**顺序保证：** 终态记录必须在「结果对外可见」之前写盘。CLI 在看到结果后会立刻
`exit`，若先公布结果再写记录，进程可能死在 rename 之前，留下一条永远
「running」的记录。因此 `drive_to_completion` 先 `finalize()`（发布终态记录）
再 `set_result()`；`finalize` 用写锁与心跳互斥，终态记录不会被慢一拍的心跳
覆盖。

## 6. CLI

```sh
# 列出现在/最近的运行（默认只列还能操作的：live + stale）
nsk ps
nsk ps --all
nsk ps --json

# 跨进程取消：接受完整 UUID 或 `ps` 打印的前缀（唯一才接受）
nsk cancel 3f2a91c7
nsk cancel 3f2a91c7 --timeout 60 --json

# 读一条记录（运行中也能读；退出码与 run 一致，运行中为 0）
nsk inspect --id 3f2a91c7
nsk inspect --id 3f2a91c7 --json

# 仍然支持旧用法：重读结果文档
nsk inspect result.json
```

`nsk run` 启动时把沙盒 id 打到 stderr（`[nsk] sandbox <id> created — cancel
with nsk cancel <id>`），因此从另一个终端即可取消；`--no-registry` 关闭发布，
退回第一阶段行为（不写盘）。日志统一写 stderr，stdout 只留机器可读输出。

## 7. 安全边界

- **同用户**：状态目录 `0700`，记录与他人无关；跨用户取消在设计上不支持
  （也无意义——不同用户的进程本就不可互相信号）。
- **取消不是 kill 通道**：请求只是「请属主按自身语义取消」，属主仍会走
  `lifecycle::cancel`（隔离拆除、workspace 清理、证据记录）。任何能被写该目录
  的人本来就能直接 `kill` 该用户的进程，因此不构成新增提权面。
- **拒绝伪造终态**：记录是诊断，不是权威——`inspect` 展示它，`wait` 仍来自
  进程退出；`cancel` 只接受「属主会读到」的请求，不为 stale 记录留下无人读取
  的请求文件。
- **不做 pid 推断**：见 §4。

## 8. 已知限制（如实记录）

1. **同机、同用户**才有意义（远程 = 另一终端/另一进程，不是另一台机器）。
2. **没有守护进程**：不能在沙盒提交/排队/跨会话存活。需要「提交后进程退出、
   沙盒继续跑」属于另一个特性（需要日志落盘、重连、守护进程自身被监督），
   不在本项范围。
3. **不跨进程转发输出流**：`inspect --id` 给出状态、用量与诊断，stdout/stderr
   仍在属主进程内收集（想取回输出请让 `run` 用 `--json` 落盘）。
4. **stale 记录不自动清理**：`nsk cleanup` 会修剪 24 h 前的终态记录，并回收
   stale 记录对应的存量工作目录（`find_stale_workspaces`）。
5. **每次 `start` 修剪一次**终态记录，写入频率 1 Hz、单条数百字节，长跑场景
   的 IO 成本可忽略。
