# 磁盘限额机制评估（是否引入硬配额）

**对应待办：** to-do.md 第四节「磁盘硬配额」；
**设计书：** §7.4（限值证据）、§6.4（机制阶梯）。
**结论先行：** 范围内三平台都**没有**非特权、按目录的硬配额机制。因此
`disk_quota` 继续如实上报 `Unsupported`，同时把「磁盘」一档落地为**运行时
工作目录用量看门狗**（反应式，新增能力 `disk_watchdog = Available`），并把
超限判定改成**证据驱动**（`disk_limit_hits` → `DiskLimitExceeded`）。

---

## 1. 判据

要成为「硬配额」，机制必须同时满足：

1. **非特权可用**——沙盒库不能要求 root/管理员或改 fstab；
2. **作用域是目录/子树**——限制「这个 workspace」，而不是整卷或整个人；
3. **写入即拒绝**（预防式），而不是事后发现；
4. **可观测**——被拒的写入有确定性信号，能映射到 `DiskLimitExceeded`。

## 2. 逐平台事实

### Linux

| 机制 | 能否满足 | 原因 |
| --- | --- | --- |
| cgroup v2 `io` 控制器 | ❌ | 只有**带宽**（`io.max` / `io.weight`）与 IOPS 节流，没有空间计量或容量上限；内核没有 `io.usage` 之类的配额计数器 |
| ext4 / XFS **project quota** | ❌（作库的默认机制） | 需要文件系统以 `prjquota`/`pquota` 挂载（改挂载参数，root），目录树要打上 project id（`FS_IOC_FSSETXATTR`，需 CAP_SYS_ADMIN），配额本身也要特权写入。库无法在运行时安装 |
| **RLIMIT_FSIZE** | ⚠️ 部分 | 单文件上限，超限写入返回 `EFBIG`/`SIGXFSZ`（本项目已映射 `DiskLimitExceeded`）。不是目录粒度：写满 N 个小文件不受限 |
| **Landlock** | ❌ | 访问控制（能否打开/写某路径），不做容量计量 |
| tmpfs `size=` | ❌（作默认） | 需要挂载一个专用 tmpfs（root），且会改变语义（内存占用、非持久） |

结论：硬配额只能由**部署侧**预先配置（project quota 或专用卷）。这不是沙盒
库能在运行时替用户完成的动作。

### Windows

| 机制 | 能否满足 | 原因 |
| --- | --- | --- |
| **NTFS 磁盘配额** | ❌ | 粒度是「卷 + 用户」：管理员用 `fsutil quota` 设定某用户在该卷上的总量，作用于该用户在该卷的**所有**文件；没有按目录的配额 API |
| Job Object | ❌ | 只有内存/CPU rate/进程数/UI 限制，没有任何磁盘维度 |
| AppContainer | ❌ | capability 决定可达性，不计量容量 |
| `SetFileInformationByHandle`（EOF/有效数据长度） | ❌ | 只设置单个文件长度，不是配额 |

结论：按目录硬配额需要「每沙盒一个卷」这类部署改造（VHD/卷挂载 + 配额），
超出进程级沙盒库的范围。

### macOS

| 机制 | 能否满足 | 原因 |
| --- | --- | --- |
| **APFS 卷配额/预留** | ❌ | 卷粒度：`diskutil apfs addVolume … -quota`，需 root 且要独立卷；无法对已有卷里的子目录设配额 |
| Seatbelt（sandbox-exec） | ❌ | 只有 file-read/write 等访问规则，没有容量规则 |
| `RLIMIT_FSIZE` | ⚠️ 部分 | 同 Linux：单文件上限，非目录粒度 |

结论：同 Windows，硬配额属于「卷编排」，不是 API 能做的事。

## 3. 决定

**不做「假装是硬配额」的实现。** 具体落地：

1. 能力报告：`resources.disk_quota` 保持 `Unsupported`（诚实声明），新增
   `resources.disk_watchdog = Available`（机制属于运行时，与 Provider 无关：
   它遍历的是宿主上的工作目录）。
2. 策略阶梯（`nsk-policy`）：磁盘限额从「咨询性」改为**反应式档**——
   `disk_watchdog` 可用时，applied limit 记 `Available` +
   mechanism `workspace usage watchdog`，并写一条 `NSK4001`
   （`RESOURCE_LIMIT_DEGRADED`）说明「反应式、可能超调」；看门狗不可用时
   退回原来的咨询性记录（`Unsupported` + advisory），绝不虚报。
3. 执行（`nsk-runtime::disk_watchdog`）：
   - 采样工作目录的全部常规文件大小（`symlink_metadata`，**不跟随符号链接**，
     因此不会被链接环困住，也不会把宿主其它数据算进来）；
   - 单次遍历预算 50 000 条目，超预算即标记「不完整」——只可能**低估**，
     不会凭空多算；
   - 间隔自适应：`8 × 上次扫描耗时`（采样占空比约 12.5%），夹在 200 ms–2 s；
     用量达到限额 80% 时改为 `2 × 耗时`，上限 500 ms（贴近限额时优先缩短
     检测窗口）；
   - 超限：写 `NSK4300` 诊断 + 发 `LimitExceeded(Disk)` 事件 + 计数
     `disk_limit_hits`，然后整树终止（provider `terminate`）。
4. 判定（`nsk-runtime::lifecycle::derive_status`）：整树被终止后，只有
   `disk_limit_hits > 0` 才映射 `DiskLimitExceeded`；没有证据就是
   `NonZeroExit`（§7.4 不变）。峰值 `disk_usage_bytes` 与计数写进
   `ResourceUsage`，结果文档可审计。

## 4. 语义与残余风险（如实记录）

| 事实 | 说明 |
| --- | --- |
| 反应式，非预防式 | 超调上界 ≈ `采样间隔 × 写入速率`。实测：64 MiB 限额、`dd` 以约 600 MB/s 写入时，首个采样点（200 ms）看到 160 MiB（≈2.5×）才击杀；写入速率越低越接近限额 |
| 只能观察工作目录 | 沙盒把数据写到工作目录之外（若策略允许）不计入；符号链接指向的目标不计入 |
| 大目录有观察上限 | 条目预算 50 000；超出后为低估，检测变慢但不会误杀 |
| 用户自带工作目录会被整体计量 | `workspace.root` 指向已有目录时，该目录现有内容计入用量（与「限额针对工作目录」的语义一致） |
| 定期扫描有成本 | 空目录接近零；单次耗时随条目数增长，但间隔随耗时自动放宽，且 2 s 封顶 |
| 与 `RLIMIT_FSIZE` 互补 | 单文件超限仍由内核 `SIGXFSZ` 确定性拦截（`DiskLimitExceeded`），看门狗覆盖「总量」维度 |

## 5. 未来若要真硬配额

按成本从低到高，任何一条落地后即可把 `disk_quota` 改为 `Available`（并让阶梯
优先选它）：

1. **部署侧 project quota**（Linux）：宿主预先以 `prjquota` 挂载，并把工作目录
   基座分配给一个 project id；库只负责在限额变化时写配额——需要一次 root
   配置，之后沙盒本身仍非特权。
2. **每沙盒专用卷**（Windows VHD / macOS APFS 卷）：workspace 挂成一个有配额的
   卷；代价是创建/销毁卷的开销与权限。
3. **可插入的配额后端**：把 `disk_quota` 变成 `Provider` 可实现的 trait 方法，
   由部署方注入（当前不做：没有真实后端可验证，写了也只是空壳）。

在上述任一落地前，本项保持「诚实上报 + 反应式执行 + 证据判定」。
