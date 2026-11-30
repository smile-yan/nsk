# macOS 沙箱机制后继方案评估（§12.2）

> 2026-11-30。评估对象：Apple 移除 `sandbox-exec` 后 macOS Provider 的
> 边界机制。判据见 §2，事实依据见 §3 与本机实测（macOS 26.6.2 /
> build 25G83）。结论与路线见 §1 / §6，**本节不改变现有能力报告口径**：
> 在替代机制完成功能验证并接入探针之前，能力仍按 `docs/macos-provider.md`
> 如实上报。

## 1. 结论

**不迁移。** 现状（`sandbox-exec` + 功能验证探针）继续作为 macOS 的
PoC 级边界，理由不是"够用"，而是每个候选机制都**在结构上**无法同时满足
本项目的四条硬约束（约束任意未改写进程树 / 运行期任意路径作用域 /
文件+网络两域 / 失败即拒绝），详见 §5 矩阵：

| 候选 | 判定 | 致命点 |
| --- | --- | --- |
| App Sandbox（entitlements） | **不适用** | 编译期签名绑定，容器路径与粗粒度网络 entitlement 无法表达策略；任意用户二进制无法在不重签的前提下进入容器 |
| Endpoint Security | **L2 预案**（非默认） | 需 root + Apple 授予的受限 entitlement + 签名 app bundle；网络域在 macOS 26.4 前无文档化授权事件，入站监听无授权事件 |
| 直调 libsandbox | **仅后备（L1）** | 公开契约只承诺命名 profile（`SANDBOX_NAMED`），内联 SBPL 属未文档行为 |
| 虚拟化（Linux/macOS 客体） | **强隔离档，非后继** | 改变执行契约（跨平台二进制/路径/启动成本），不是进程级机制 |

代价最低、收益最实的三件事（§6）：把"机制还在"从假设变成**启动期守门**；
把内联 profile 的落地从"依赖外部二进制"改为**可选的进程内后备**；
把 ES 迁移从"技术选型"降级为**需要产品决策（root + Apple 审批）的预案**。

Apple 侧的现实约束值得如实记录：`sandbox-exec` 自 macOS 10.13.6 起在
man page 标 `DEPRECATED`（近十年），但本机 macOS 26.6.2 上该二进制仍为
**platform 签名**（`Platform identifier=26`、universal `x86_64 arm64e`），
系统仍携带 **511 个** `.sb` profile（`/System/Library/Sandbox/Profiles`）。
该机制是 macOS 安全栈的底座而非边缘工具，移除风险低但**不为零**——因此
本评估的落点是"可观测 + 可降级"，不是"提前改道"。

## 2. 评估判据

任何候选必须逐条给出 是/否，任一"否"即不能作为通用后继：

1. **任意未改写进程树**：能约束 `/bin/sh`、`python3`、`node` 这类既有
   二进制及其全部后代，无需重签、无需配合 SDK、无需环境变量。
2. **运行期路径作用域**：能按每次运行的 workspace / `writable_paths`
   生成策略，而不是编译期固定。
3. **文件 + 网络两域**：写收敛与 `Disabled` / `LoopbackOnly` 语义都要
   能表达（`LoopbackOnly` 是细粒度：只放行 `localhost`）。
4. **无 root**：普通用户跑 CLI 即可生效（§2.7 最小权限）。
5. **无 Apple 审批**：不依赖需要人工申请、可能被拒发的 entitlement。
6. **公开文档化 API**：符合 §12.2「不应依赖未经验证的私有 API 作为
   正式安全边界」。
7. **可 fail-closed**：机制不可用时能确定性地拒绝，而非静默降级。
8. （软）迁移成本与 Linux/Windows 能力模型的一致性。

## 3. 现状基线（实测）

- **弃用但仍在**：`sandbox-exec` 的 man page 首行即 `DEPRECATED`，与
  macOS 10.13.6 的措辞一致；本机二进制 102 KiB、platform 签名、
  universal（`x86_64 arm64e`），说明仍随系统正常构建与签名，未被降级为
  legacy 组件。
- **Apple 自身重度依赖**：`/System/Library/Sandbox/Profiles` 下 511 个
  profile，其中 `application.sb` 就是 **App Sandbox 的落地形态**——即
  entitlement 最终被翻译成 SBPL 交给同一套内核 MACF 执行。这一点很重要：
  App Sandbox 不是另一套机制，而是"编译期固定 + 签名绑定"的 SBPL
  子集，它**不能**替代运行期生成 profile 的能力（§4.1）。
- **三个结构缺陷**（现状已文档化的边界之外的实现层约束）：
  1. 读路径全局放行（`(allow file-read*)`），`deny_host_paths` 无法满足；
  2. 依赖 `/usr/bin/sandbox-exec` 这个**外部二进制**存在且可执行；
  3. profile 经 `argv` 传入（`-p <profile>`），受 `kern.argmax`
     （本机 1 MiB）与单参数长度约束，`writable_paths` 极多时可能触顶。
- **失败语义已正确**：本会话自身处于沙箱内，`sandbox_apply` 返回
  `EPERM`，"机制不可用 → 拒绝执行"的链路已在真实环境被验证过
  （与 `docs/testing.md` 记录的环境前提一致）。

## 4. 候选逐项评估

### 4.1 App Sandbox（entitlements 契约）

**机制**：主程序以 `com.apple.security.app-sandbox` 签名，系统在进程启动
时按 entitlements 施加 `application.sb`；写操作被限制在
`~/Library/Containers/<bundle-id>`；子进程要继承父沙箱，必须**恰好**带
`app-sandbox` + `inherit` 两个 key，多带任何其他 App Sandbox entitlement
系统会中止子进程。

**逐条判据**：

| 判据 | 结果 | 说明 |
| --- | --- | --- |
| 任意未改写进程树 | ❌ | 子进程需**重新签名**为 `app-sandbox`+`inherit`；对 `/bin/sh`、`python3` 这类系统/第三方二进制无法逐个重签（且重签会破坏其签名与公证） |
| 运行期路径作用域 | ❌ | 可写域固定在容器；容器外只能靠用户主动选择（powerbox / security-scoped bookmark，需要 GUI）或 `temporary-exception.files.absolute-path.*`（审核敌对，属调试手段） |
| 文件+网络两域 | ❌ | 网络 entitlement 只有 client/server 粒度，无法表达 `LoopbackOnly`；入站监听同理 |
| 无 root | ✅ | 普通用户即可 |
| 无 Apple 审批 | ⚠️ | 常规 entitlement 无需审批，但 App Store 分发对 `temporary-exception` 基本不放行 |
| 公开文档化 | ✅ | 契约明确 |
| fail-closed | ✅ | 未声明即拒绝 |

**判定：不适用为通用后继。** 它不是"另一条路"，而是把 SBPL 在**编译期
固化**并绑定签名——与本项目"运行期按策略生成作用域"的模型正交。唯一
有价值的用法是：若 NSK 未来以签名 `.app` 形态分发，可用它做**外层**
（进程身份、容器、网络粗粒度），内层仍需要 Seatbelt 做路径收敛。这属于
产品形态变化，不是机制替代。

### 4.2 Endpoint Security（ES）

**机制**：特权客户端订阅内核事件，`AUTH` 类事件在系统调用处阻塞等待
允许/拒绝，`NOTIFY` 类只事后通知。

**能力覆盖**（按公开文档）：

- 文件域：`AUTH_OPEN`（可读 `path` 并用 `es_respond_flags_result`
  降级写标志）、`AUTH_CREATE` / `AUTH_UNLINK` / `AUTH_RENAME` /
  `AUTH_LINK` / `AUTH_CLONE` / `AUTH_TRUNCATE` / `AUTH_CHDIR` /
  `AUTH_MOUNT` 等，均自 macOS 10.15/11 起文档化 → **可实现写收敛，
  且能比 Seatbelt 更细（可按 open 的 flags 降级为只读）**。
- 执行域：`AUTH_EXEC` → 可拦可执行文件，强于现状。
- 网络域：**短板**。已文档化的 IP 网络事件只有 `NOTIFY_CONNECT` 一类
  （只观测）。本机 SDK 的 `ESTypes.h` 里**没有**任何
  `ES_EVENT_TYPE_AUTH_CONNECT` / `AUTH_BIND` / `AUTH_LISTEN`，可拦截的
  出站连接在 macOS 26.4 才以 `ES_EVENT_TYPE_RESERVED_5` / `_6` 形式
  出现，**苹果未写文档**（第三方逆向确认可订阅、15 s 响应截止期）；
  入站 `bind` / `listen` **没有**授权事件，只能事后通知。头文件中存在的是
  `AUTH_UIPC_CONNECT` / `AUTH_UIPC_BIND` / `AUTH_XPC_CONNECT`（UNIX
  socket / XPC 域，不是 IP 网络）。内容检查/代理必须走 Network Extension
  （另一套受限 entitlement + 内容过滤扩展）。

**前置条件**（这是判定的关键）：

- 必须 **root**（`es_new_client` 否则 `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`）；
- 必须带 `com.apple.developer.endpoint-security.client`，**需向 Apple
  申请**，且 Apple 可以只授予开发用途而拒绝分发用途；
- 必须以**签名 app bundle + provisioning profile** 形态分发（连 daemon
  也要打成 bundle）；
- 需要用户在系统设置中授予完全磁盘访问/批准该客户端；
- 事件流是**全系统**的，需要 `es_mute_path`/`es_mute_process` 降噪，
  并为每个沙盒把归属（audit token → 进程树）维护成注册表——pid 复用、
  事件竞争都要处理；
- `AUTH` 事件有截止期，超时客户端被系统终止 → 本地决策必须是常数级，
  不能等外部输入。

**逐条判据**：任意未改写进程树 ✅；运行期路径作用域 ✅（文件域）；
文件+网络两域 ❌（网络域依赖未文档事件，入站无授权）；无 root ❌；
无 Apple 审批 ❌；公开文档化 ⚠️（文件域 ✅ / 网络域 ❌）；fail-closed ✅。

**判定：L2 预案，非默认。** 它不是"更好的 Seatbelt"，而是"另一种形态的
产品"——特权守护进程 + Apple 授权，与 §2.7 最小权限直接冲突。只有当
NSK 决定走"常驻安全代理"路线（并且愿意承担审批与 root）时才成立；
届时文件域用 ES、网络域仍需 Seatbelt 或 PF 兜底。

### 4.3 直调 libsandbox（进程内应用 profile）

**事实**：当前 SDK 的 `<sandbox.h>` 只声明 `sandbox_init(profile, flags,
errorbuf)` 与 `sandbox_free_error`，注释写明 **`flags` 必须为
`SANDBOX_NAMED`**（即只接受 `kSBXProfile*` 命名 profile），且该 API 自
macOS 10.8 起 `API_DEPRECATED("No longer supported")`。以 `flags=0` 传
**内联 SBPL 字符串**是历史上被广泛使用（Chromium、Nix 等）的行为，但
**不在公开契约内**。

**这带来一个反直觉的结论**：就"运行期任意 profile"这一需求而言，
`sandbox-exec -p <profile>`（man page 明文记录的选项）反而是**契约性更强**
的一侧；直调库函数属于未文档行为。

**但仍值得作为 L1 后备**，理由是实现层收益明确：

- 不再依赖某个具体二进制存在（Apple 可能先删 CLI 而保留系统 profile
  加载能力——系统 profile 与 App Sandbox 都走同一套内核机制）；
- 免去 `argv` 长度约束与 profile 在启动瞬间出现在进程参数里的暴露；
- supervisor 已有 **pre-exec 钩子**（现用于 setrlimit），在同一位置
  `sandbox_init` 即可，零额外进程。

**约束**：必须 (a) 显式标注"未文档行为"，(b) 应用后做**功能自检**
（越权写必须被拒），(c) 失败即中止子进程（fail-closed），(d) 能力报告
口径不变——后备成功不等于"官方支持"。

### 4.4 虚拟化边界

- **Linux 客体**（Virtualization.framework / Apple Containerization /
  Lima）：可拿到 namespace + cgroups + seccomp 的完整语义，但 macOS 原生
  二进制无法在其中运行——等于把 macOS Provider 替换为"Linux Provider +
  路径映射"，执行契约（路径、临时目录、home、可执行文件集合）整体改变。
- **macOS 客体**（Apple silicon 上 `VZMacOSBootLoader`）：二进制兼容，
  但需要独立 macOS 安装镜像（数十 GB）、每次运行数十秒启动、且需符合
  Apple 的虚拟化许可条款；对"跑一条命令"的 CLI 语义是数量级的成本错配。

**判定**：可作为**强隔离档**（面向高风险任务、多租户）单独提供，不是
进程级后继。真要"与 Linux 一致的强边界"，这件事的正确答案是把负载交给
Linux Provider，而不是在 macOS 上模拟它。

### 4.5 已排除项

- `chroot`：需 root，且只改路径解析，不约束网络与 exec；
- `pf`：无 per-process 语义，无法按沙盒划分；
- Network Extension（`NEFilterDataProvider` / per-app VPN）：需另行申请
  entitlement + 内容过滤系统扩展 + 用户批准，且与文件域无关；
- `DYLD_INSERT_LIBRARIES` 用户态拦截：SIP / 硬化运行时 / library
  validation 下对系统二进制不可靠，且被绕过面大。

## 5. 对比矩阵

| 维度 | Seatbelt（现状） | App Sandbox | Endpoint Security | libsandbox 直调 | 虚拟化 |
| --- | --- | --- | --- | --- | --- |
| 任意未改写进程树 | ✅ | ❌ | ✅ | ✅ | ⚠️ 需客体内重跑 |
| 运行期路径作用域 | ✅ 写域；读域全局 | ❌ | ✅ 读写均可 | ✅ 同 Seatbelt | ✅ |
| 网络域（含 LoopbackOnly） | ✅ | ❌ 仅粗粒度 | ❌ 文档化 AUTH 缺失 | ✅ | ✅ |
| 无 root | ✅ | ✅ | ❌ | ✅ | ⚠️ 需签名 virtualization entitlement（无需 root） |
| 无 Apple 审批 | ✅ | ⚠️ | ❌ | ✅ | ✅ |
| 公开文档化 | ⚠️ 弃用但文档在 | ✅ | ⚠️ 分域 | ❌ | ✅ |
| fail-closed | ✅ 已实现 | ✅ | ✅ | ✅ 需自检 | ✅ |
| 资源域（内存/进程数） | 看门狗（reactive） | 无 | 无 | 无 | ✅ 原生 |
| 迁移成本 | 0 | 高（产品形态） | 高（守护进程+审批） | 低 | 很高 |

## 6. 决策与路线

**L0（保持，默认）**：`sandbox-exec` + 探针功能验证。能力报告与边界说明
不变（`docs/macos-provider.md`）。弃用状态在探针诊断中已明示。

**L1（补强，低成本，建议实施）— 2026-11-30 已落地**（实现与约束见
[macos-provider.md](macos-provider.md)「机制守门与 L1 内联后备」）：

1. 探针记录**机制基线**（`sandbox-exec` 存在性/可执行/平台签名、
   OS 版本），写进诊断——"机制被替换或降级"是可观测事件，而不是等到
   用户报错。**已实现**（`codesign` 判 `Platform identifier=`）。
2. 增加**后备落地路径**：pre-exec 钩子内直调 `sandbox_init`（内联
   profile），成功与否以功能自检判定；仅当 CLI 路径不可用时启用。
   **已实现**：钩子应用后以「越权金丝雀必须写不进去」自检，失败即中止
   子进程；失败原因经专用管道回传（std 只回传 errno）；探针每次也用真实
   spawn 验证该路径，故后备在需要前即「已知可用」。
3. 两条路径都失败 → 维持现状的 fail-closed（隔离请求被拒）。

**L2（预案，需产品决策）**：ES 特权守护进程。触发条件：需要"按次
`open` 决策"（如交互式授权、按文件降级只读）、或需要与 EDR 共存的产品
形态。前置投入：Apple entitlement 申请、root 部署、事件归属注册表、
决策性能预算。**网络域届时仍需 Seatbelt/PF 兜底**。

**L3（另立档位）**：虚拟化强隔离，面向高风险/多租户，与进程级沙箱
并列而非替代。

**明确不做**：以 App Sandbox 作为通用后继；以 libsandbox 直调冒充
"官方支持"；在 macOS 上用虚拟机模拟 Linux 语义。

## 7. 迁移判据（可观察信号 → 动作）

| 信号 | 动作 |
| --- | --- |
| `sandbox-exec` 缺失或执行失败，探针功能自检不过 | 已实现：`filesystem/network_isolation` 报 `Unsupported`（缺失）/ `Failed`（找到但自检不过），隔离请求 fail-closed |
| 同上，且 L1 后备自检通过 | 报 `Available`，诊断标注"经未文档后备路径生效"（不改变 §2.4 语义） |
| 两条路径均失败 | 拒绝隔离请求（现状行为），诊断给出可操作建议（改用 `--relax-unsupported` 或强隔离档） |
| SBPL 语义静默变化（profile 被接受但越权写不再被拒） | 探针的**阳性/阴性双向断言**会捕获 → `Failed` → fail-closed |
| Apple 宣布移除/替换 | 启动 L2 评估（需 entitlement 与 root 决策），L3 作为兜底档 |

## 8. 开放问题

1. Apple 是否会把内联 profile 的 `sandbox_init` 纳入新的受支持 API
   （目前只有弃用声明，无替代品公告）。
2. ES 出站 `AUTH` 事件（`RESERVED_5`）何时正式文档化；是否覆盖 UDP 与
   UNIX domain socket；入站 `bind`/`listen` 是否会获得授权事件。
3. macOS 客体虚拟化的许可与自动化 provisioning 成本是否可接受（决定
   L3 能否产品化）。
4. 若走 L2，`drop_privileges`/最小权限如何与 root 守护进程共存（可能的
   形态：守护进程只做决策，执行仍在用户态受限子进程）。

## 9. 评估方法与限制

- 事实来源：Apple 文档（Endpoint Security、entitlements）、本机 SDK 的
  `EndpointSecurity/ESTypes.h` 与 `<sandbox.h>`、`sandbox-exec(1)`
  man page、系统 profile 清单（511 个 `.sb`）与二进制签名（`codesign`/
  `kern.argmax` 均本机实测）、公开的第三方分析（ES 网络事件部分）。
- **未做**：ES 客户端实机验证（需要 entitlement 与 root，本项目环境不
  具备）。libsandbox 后备已按 §6 L1 落地（2026-11-30），其**成功分支**的
  实机验证仍待常规开发机 / macOS CI：评估当次与本机复核环境自身即运行在
  沙箱内，`sandbox_apply` 返回 `EPERM`（属环境约束而非机制结论，见
  `docs/testing.md`），只能验证 fail-closed 一侧（`sandbox_init failed:
  Operation not permitted` → 拒绝 spawn）。
- 本评估不改变任何能力报告口径：**未接入探针并功能验证的机制，一律
  不上报 `Available`**（§2.4 / §2.6）。

## 10. 参考

- `sandbox-exec(1)`（本机 man page，`DEPRECATED` 段落）
- `<sandbox.h>`（macOS 26 SDK：`sandbox_init` / `SANDBOX_NAMED` /
  `API_DEPRECATED("No longer supported", macos(10.5, 10.8))`）
- `EndpointSecurity/ESTypes.h`（macOS 26 SDK：无 `AUTH_CONNECT` /
  `AUTH_BIND` / `AUTH_LISTEN`；`RESERVED_5` / `_6` 自 26.4 起存在）
- Apple Developer：Endpoint Security（`es_event_type_t`、`es_new_client`）、
  `com.apple.developer.endpoint-security.client`（需向 Apple 申请）
- Apple Developer：App Sandbox / Enabling App Sandbox Inheritance
  （子进程必须恰好两个 entitlement）
- 第三方分析：ES 网络 AUTH 事件在 macOS 26.4 以 `RESERVED_5` 形式出现、
  未文档化、15 s 截止期（Patrick Wardle 等公开逆向）
- 本项目：`docs/macos-provider.md`、`docs/security-model.md`；设计书
  `erust-rust-native-sandbox-kernel.md` §2.4 / §2.6 / §2.7 / §12.2；
  `crates/nsk-provider-macos/src/{probe,seatbelt,lib}.rs`
