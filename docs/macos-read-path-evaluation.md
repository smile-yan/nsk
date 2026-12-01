# macOS 读路径收敛评估（§12）

> 2026-12-01。评估对象：Seatbelt 拒绝式 profile 下 `file-read` 的收敛方式，
> 即「能不能把沙箱里的读操作也按路径限制住」。事实依据见 §3（本机
> macOS 26.6.2 / arm64 实测 + 系统自带 profile 静态审计），结论见 §1，
> 落地内容见 §5。**本评估不改变能力报告口径**：
> `filesystem.deny_host_paths` 仍按 `prepare` 直接拒绝处理。

## 1. 结论

| 方案 | 判定 | 理由 |
| --- | --- | --- |
| A. 全量 `file-read` 白名单（`(deny default)` + 逐路径 allow） | **不实施** | 需维护一份覆盖系统 + 全部工具链的路径清单；清单漏一项即"任何二进制都起不来"，失败模式比收益更贵（§4） |
| B. 目标化读拒绝（凭据库 deny-list，`allow` 之后追加 `deny`） | **已实施** | 固定 10 条、几乎零维护，堵掉价值最高的读（私钥、云凭据、钥匙串数据库）（§5） |
| C. 维持全局 `(allow file-read*)` | **不选** | 沙箱进程可读调用者的 `~/.ssh/id_*`、`~/Library/Keychains/*.keychain-db`；这是真实缺口，不是理论缺口（§2） |

一句话：**读路径从"完全不收敛"改为"定向不收敛"**——不是白名单，也不假装
是白名单。`deny_host_paths` 语义（未列出的宿主路径不可达）在 macOS 上依旧
无法满足，仍 fail-closed，能力报告不变（§2.4 / §2.6）。

## 2. 问题与威胁模型

当前 profile（`crates/nsk-provider-macos/src/seatbelt.rs`）的读规则是
`(allow file-read*)`：全局放行。这是 dyld / framework / 工具链不可预测导致的
必然结果，但它同时意味着：

- 沙箱进程以**调用者的 uid** 运行，能读调用者能读的一切；
- 具体到本机实测存在的凭据位置：`~/.ssh`（私钥）、`~/.config/gh`（GitHub
  token）、`~/.docker`（registry 凭据）、`~/Library/Keychains`（
  `login.keychain-db` 等加密数据库文件——文件本身可读，离线爆破可行）；
- 网络策略为 `AllowAll` 时，这条读权限直接构成可外发通道。

这不是"沙箱没做好"，而是 Seatbelt 的读维度在"要能跑任意二进制"前提下
**必须**放宽。缺口是明确的、可枚举的：**凭据库**。

## 3. 实测基线（本机 macOS 26.6.2 / arm64）

- **共享缓存搬家**：dyld 共享缓存位于
  `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/`（合计 **6.2 GB**，
  `dyld_shared_cache_arm64e.01` 单文件 1.7 GB）；Cryptex 之前的经典路径
  `/private/var/db/dyld` 在本机**已不存在**（`ls` 返回 ENOENT）。任何写死
  旧路径的白名单在系统升级后会让**所有**二进制起不来。
- **系统库规模**：`/System/Library/Frameworks` 305 项、
  `/System/Library/PrivateFrameworks` **2232** 项；`/usr/lib/*.dylib` 只剩
  **12** 个（其余都在共享缓存里）。即"按文件枚举"不可行，"按目录枚举"也
  需要覆盖几十个根，且私有框架可被 `dlopen` 动态加载。
- **工具链在系统之外**：本机 `/usr/bin/python3` 的真身是
  `/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9`
  ；另有 `/opt/homebrew`（25 项）、`~/miniforge3`、`~/.workbuddy/binaries/python/…`
  等多套解释器。同一台机器上两个用户、或每次 `pip install` 新增的
  `.so`，都可能落在白名单之外。
- **Apple 自己的全量白名单长什么样**：系统携带 **511** 个 `.sb` profile；
  `application.sb`（App Sandbox 的落地形态）**974 行**、仅 `allow file-read`
  就有 **35 条**规则，还得 `(import)` 公共片段，且它是**编译期签名绑定**——
  Apple 有能力为每个 app 生成专属容器，本项目要跑的是"用户当下想跑的任意
  二进制"，没有这个前提。
- **规则顺序语义（方案 B 的前提）**：`application.sb` 第 80 行
  `(allow file-read* process-exec (subpath "/Library"))`，第 81 行立刻
  `(deny file-read* … (subpath "/Library/Preferences"))`，第 93 行又
  `(allow file-read* (subpath "/Library/Preferences/Logging"))`——**后出现的
  规则覆盖先出现的**（last-match-wins）。第 543 行
  `(deny file-read* file-write* (home-subpath "/Library/Keychains/${ANY_UUID}"))`
  说明 Apple 自己也在用"宽 allow + 窄 deny"收钥匙串。

## 4. 方案 A：全量 `file-read` 白名单（不实施）

设想要写的 profile 是：

```sbpl
(version 1)
(allow file-read* (subpath "/System") (subpath "/usr/lib") … (subpath <workspace>))
(allow process-exec* …)
```

逐项成本：

1. **清单必须完整，否则连 `true` 都跑不起来。** 缺 `/System` → dyld 找不到
   共享缓存；缺 `/private/etc` → `getpwuid`/`resolv.conf` 失败；缺
   `/private/var/folders/…/T` → 多数运行时（Python/Node/JVM）直接 abort。
   这不是"某个功能不可用"，是**整体不可用**，而且 fail-closed 语义下就是
   全量拒绝。
2. **清单随系统版本漂移**（§3 第一条：Cryptex 搬家）。一份 2025 年写对的
   清单在 2026 年的系统上会全盘失效，而本项目没有 macOS 版本的发布矩阵去
   验证每一条。
3. **清单随工具链漂移，且是用户空间的事。** Homebrew / conda / pyenv /
   Xcode CLT / 用户自建的 `node_modules`、`~/.cargo`、JDK——沙箱要跑的是
   "用户当下想跑的二进制"，白名单却要求**事先**知道它依赖哪些库。二者
   天然冲突。
4. **元数据维度无法回避。** 若为了保留 `stat`/`ls` 而放行
   `file-read-metadata`，则路径存在性、时间戳、属主仍然泄漏（"这里有个
   `id_rsa`，刚刚被用过"）；若连元数据一起拒绝，则 `ls ~`、`find`、包管理器
   的探测逻辑大面积失效。要么泄漏，要么不可用。
5. **失败代价不对称。** 方案 B 的失败模式是"某个凭据库仍可读"（已知、有界、
   可诊断）；方案 A 的失败模式是"沙箱完全不可用"，而运维面对不可用时的
   自然反应是把 `(allow file-read*)` 加回去——等于最终回到 C，还多了一份
   幻觉式的安全感。

结论：**在"PoC 级边界 + 跑任意二进制"的前提下，全量读白名单的收益
（读收敛）不足以覆盖其维护成本与失败模式**。它不是"做不到"，而是"做这件事
的正确代价是成为操作系统 vendor"。

## 5. 方案 B：目标化读拒绝（已实施）

### 5.1 机制

在全局读允许之后，追加一条只针对凭据库的拒绝规则：

```sbpl
(allow file-read*)
(deny file-read* (subpath "/Users/me/.ssh") (subpath "/Users/me/Library/Keychains") …)
```

顺序即语义（§3 最后一条）：SBPL 后出现的规则覆盖先出现的，所以这条
`deny` 必须写在 `allow` 之后；代码里有单测钉住这个顺序
（`read_deny_is_emitted_after_the_global_read_allow`）。

### 5.2 默认清单（`crates/nsk-provider-macos/src/read_deny.rs`）

相对调用者 `$HOME` 的固定 10 条，**只包含"存在即等于机密"的位置**：

| 条目 | 内容 |
| --- | --- |
| `.ssh` | SSH 私钥、`authorized_keys`、known_hosts |
| `.gnupg` | GPG 私钥环 |
| `.aws` | 云访问密钥 |
| `.kube` | 集群凭据 |
| `.docker` | registry 认证 |
| `.netrc` | 明文机器登录口令 |
| `.npmrc` | npm token |
| `.git-credentials` | 明文 git 凭据 |
| `.config/gh` | GitHub CLI token |
| `Library/Keychains` | 登录钥匙串数据库（加密文件本体） |

刻意**不含**正常构建需要的东西：`~/.gitconfig`、`~/.cargo`、`~/.rustup`、
`~/Library/Caches`、`~/.config`（除 `gh` 外整体保留）。不存在的条目直接跳过
（不在诊断里制造噪声）。

两类例外会被**丢弃并写进结果诊断**，因为拒绝它们等于让沙箱读不到自己的
工作区：

- 条目**包含** workspace（`workspace.starts_with(entry)`）；
- 条目**包含**某个 `writable_paths` 成员。

反过来，"条目本身在 workspace 内部"是调用者的主动收窄，保留。

### 5.3 配置

`MacOSProviderConfig`：

- `deny_host_credentials: bool`（默认 `true`）——关掉即回到方案 C，并在
  `prepare` 诊断里明说"凭据库可读"；
- `extra_read_deny_paths: Vec<PathBuf>`——在默认清单之外追加（也用于测试
  与把某个自定义机密目录纳入）。

### 5.4 验证（不假定，只验证）

- **探针**（每次 `doctor`/运行都做）：在临时目录造一个文件，先用
  「无 deny 的 profile」`cat` 成功（阳性对照），再用「同一 profile + deny
  该目录」`cat` 必须失败；两者都成立才报
  `MacOSProbeReport::read_deny = Available`，否则降级为 `Failed` 并在诊断
  里写明"凭据仍可能可读"。这条验证把"顺序语义有没有变"从假设变成每次
  探测都重新确认的事实。
- **端到端**（macOS 本机/CI）：`host_credential_paths_are_not_readable`
  用真实 `cat` 在沙箱内读一个被拒绝的文件（必须 `EPERM` 且内容不泄漏），
  再用关闭拒绝的 provider 读同一文件（必须成功）——一对正负对照。
- **顺序**：`read_deny_is_emitted_after_the_global_read_allow` 断言 deny 规则
  在 allow 之后、且合并成一条规则。

### 5.5 边界（如实记录）

- 这是**定向读拒绝**，不是 `deny_host_paths`：未列入的宿主路径依然可读。
  `filesystem.deny_host_paths = true` 仍被 `prepare` 拒绝。
- 拒绝是**按子树**的：`~/.ssh` 整棵不可读，包括调用者本来想共享的
  `~/.ssh/config`。需要在沙箱里用 SSH 的 workload 应把配置与密钥放进
  workspace（或关掉拒绝），诊断里会说明这一点。
- 只影响 `file-read*`（data + metadata），不影响写：被拒绝路径仍然能写
  （写权限另有独立白名单）。
- 与 `isolate_root`／namespace 无关：路径仍是宿主真实路径。

## 6. 方案 C：维持现状（不选）

理由已在 §2：本机实测可读的凭据库是**存在的**（`~/.ssh`、`~/.config/gh`、
`~/.docker`、`~/Library/Keychains`），且当 `network = AllowAll` 时构成实际外发
通道。PoC 级边界可以接受"隔离强度有限"，但不能接受"明知道钥匙串能被读还
不做成本几乎为零的收敛"。

## 7. 判定矩阵

| 维度 | A 全量白名单 | B 目标化拒绝（已落地） | C 现状 |
| --- | --- | --- | --- |
| 宿主路径是否可读 | 仅清单内 | 除凭据库外全部 | 全部 |
| 维护成本 | 高（随系统/工具链漂移） | 近零（固定 10 条） | 零 |
| 失败模式 | 沙箱完全不可用 | 某凭据库仍可读 | 凭据全可读 |
| 可验证性 | 需为每种工具链建矩阵 | 探针 + 一对正负对照 | — |
| 是否满足 `deny_host_paths` | 语义上接近 | 否 | 否 |
| 结论 | 不实施 | 实施 | 不选 |

## 8. 复评触发条件

出现下列任一情况时重新评估方案 A（而不是现在就做）：

1. 需要**多租户**（同一主机跑互不信任的调用方）：那时"宿主路径不可达"是
   硬需求，A 或更强的边界（虚拟机档）才有意义；
2. macOS 提供**文档化的读作用域 API**（例如 ES 的 `AUTH_OPEN` 在无 root
   场景下的正式替代），使"按路径收敛读"不再依赖手工清单；
3. 本项目开始维护**按 macOS 版本**的路径清单与 CI 矩阵（当前没有）。

## 9. 方法与限制

- 方案 A 的成本论证基于**静态事实**（系统 profile 规模、共享缓存位置与
  体积、工具链分布）与 SBPL 语义，**未做运行时实测**：本会话进程自身在
  沙箱内，`sandbox_apply` 返回 `EPERM`（见 [testing.md](testing.md)），
  无法在本机跑通任何 profile。因此 A 的结论是"不划算"，不是"不可行"；
  若日后复评，第一步应是按 §8 建 macOS CI 矩阵实测。
- 方案 B **已实测**：探针功能验证 + 端到端正负对照（macOS CI 覆盖），
  规则顺序由单测钉住。
- 默认清单是**判断**而非实测得出的最优集合：它以"存在即机密"为准则，
  刻意保守。若某个 entry 在真实使用中造成阻塞，正确做法是把它移出默认
  清单并在文档里说明原因，而不是让用户去关掉整条防线。

## 10. 参考

- Apple `application.sb` / `appsandbox-common.sb`（
  `/System/Library/Sandbox/Profiles/`）：宽 allow + 窄 deny 的顺序语义、
  钥匙串按 UUID 拒绝。
- [macos-provider.md](macos-provider.md)：能力矩阵与已知边界。
- [macos-sandbox-alternative-evaluation.md](macos-sandbox-alternative-evaluation.md)：
  机制层评估（为何维持 Seatbelt）。
- [security-model.md](security-model.md)、[testing.md](testing.md)：威胁模型与
  "进程自身在沙箱内"的测试前提。
