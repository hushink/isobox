# isobox 设计共识（v1）

经多轮确认的 v1 设计共识，作为实现与评审的依据。

## 定位与形态

- v1 仅 Windows（Win10 1809+ x64），不做平台抽象层。
- 单个 Rust crate `crates/isobox`：lib（产出 rlib + cdylib + staticlib）+ `src/bin/isobox-helper.rs`，`cargo build --workspace` 同时产出；C 头文件位于 `crates/isobox/include/isobox.h`。
- UI 无关：多实例、无全局单例、声明式策略、结构化事件通道。
- 公开 API 为同步阻塞 + 库内后台线程，经 `std::sync::mpsc`/回调推送事件，不绑定 tokio；同时提供 C ABI（`src/c_abi.rs` + `include/isobox.h`）：opaque handle、UTF-8 C 字符串、策略以 TOML 传入、结果/事件以 JSON 返回、错误通过可选出参字符串报告（调用方用 `isobox_string_free` 释放），覆盖开盒/关盒、盒 CRUD、策略保存、快照、重置、导出、会话 start/pid/stop/wait/free、事件订阅轮询；FFI 边界捕获 panic 转错误，不向 C 暴露 Rust 类型。
- 依赖仅 `windows` 官方 crate + workspace 已有的 `serde`/`serde_json`/`toml`；`unsafe` 只在底层平台封装与 C ABI 边界模块，Rust 公开 API 不暴露 unsafe。

## 威胁模型与隔离机制

- 沙盒内程序视为不可信、非管理员用户态对手；隔离边界必须由 OS 强制，不把内核驱动或注入 hook 当唯一防线。
- 每个沙盒 = 一个独立本地标准用户账户（随机密码，DPAPI CurrentUser 加密存于盒元数据）+ Job Object 托管进程树 + 进程缓解策略继承系统默认（DEP/CFG/ASLR，不默认开 ACG/CIG）。
- 账户内部名 `ibx_<12位hex>`；沙盒显示名支持任意 Unicode，仅存元数据。
- 会话：每盒同时只允许一个活动属主（第二宿主拒绝）；整棵进程树退出即会话结束；宿主进程退出/崩溃则 Job 关闭杀光沙盒进程；沙盒进程不跨重启存活；多盒可并发。
- GUI 直接显示在宿主当前交互桌面。
- Job UI 限制默认启用 `READCLIPBOARD | WRITECLIPBOARD | HANDLES`（策略可逐项关闭）；同桌面下截屏无法阻断，写入文档。
- 沙盒账户均为标准用户；v1 不做"停用时禁用账户"，账户仅在删除沙盒时一并删除。

## 文件与网络

- 显式映射模型：沙盒程序用宿主原绝对路径访问被映射目录（helper 对沙盒账户授 ACL）；只读映射写入失败；读写映射直写宿主目录，不在快照内、不可回滚；未映射路径写入失败；提供"自动只读映射可执行文件所在目录"开关。
- 每个沙盒是库根目录（默认 `%LOCALAPPDATA%\isobox`，可在构造库实例时配置）下的自包含目录，按宿主 Windows 用户归属，不做跨 Windows 用户共享。Windows 对从未登录过的新账户总在 `C:\Users\<account>` 创建 profile（忽略预写的 `ProfileImagePath`，symlink 会导致回退到临时 profile），因此 provision 时由提权 helper 先以该账户引导登录一次生成 profile，再把整个 profile 目录移入盒内 `profile/` 并把 `ProfileImagePath` 指向盒内路径（跨卷时复制普通文件、丢弃旧式自引用 junction）；宿主用户与沙盒账户都对盒内 profile 有完全控制权限。删盒 = 停会话 + 清理默认位置/临时 profile 残留与 `.bak` 键 + 删盒目录 + 删账户。
- 盒目录布局：`<root>/boxes/<box_id>/{meta.json, policy.toml, grants.json, registry_grants.json, virtualization.json, profile/, snapshots/<name>/}`。已授予的映射 ACL 记录在 `grants.json`/`registry_grants.json`：下次会话启动时差量回收不再需要的映射（含自动只读映射的 exe 目录），删盒时全部回收。
- 策略落盘为可读 TOML，内部元数据为 JSON；未知策略字段报错；`meta.json`/`policy.toml`/`grants.json`/`registry_grants.json`/`virtualization.json` 均写入同目录临时文件后原子重命名，避免崩溃留下截断文件。
- 注册表映射：策略 `registry_mappings` 显式列出 `HKLM\...` 键与访问级别（`read-only`/`read-write`）；仅支持 `HKLM`/`HKEY_LOCAL_MACHINE`（拒绝 HKCU/HKCR、根键、空组件、控制字符及大小写/根别名重复键；HKCU 在沙盒内属于沙盒账户自己的 hive）。helper 按沙盒账户 SID 修改键 DACL：read-write 显式授予读+写/删/改权限；read-only 移除该 SID 的旧显式 ACE，若组/继承权限仍允许写则加显式 DENY 覆盖（必要时显式授予读），并以 `RegGetKeySecurity`/`RegSetKeySecurity` 重构 DACL，避免 `REVOKE_ACCESS` 遗留显式 DENY。不改变宿主用户/组的原有权限；未映射键仍遵循系统默认 ACL（例如 `HKLM\SOFTWARE` 下 Users 默认只读）。授权记录在 `registry_grants.json`，下次会话按冻结策略差量回收，删盒时由 helper 回收（失败则中止删除）。
- 虚拟化（v2，内核驱动随主程序强制安装）：策略 `virtualization.files` 默认 false；启用后会话启动时由 helper 通过驱动控制设备 `\\.\IsoboxControl`（IOCTL 协议版本 2，UTF-16 字段，携带沙盒 SID、盒目录/profile、有效文件映射列表、显式注册表映射列表、文件虚拟化开关与写入策略）下发该盒策略，并记录 `virtualization.json`；写入策略 `strategy` 默认 `virtualize`（未显式映射且不在盒 profile/盒内部的写/删全部重定向到盒虚拟存储，读/枚举检查虚拟层后回退宿主），可选 `deny`（拒绝未映射写/删，读/枚举走宿主）；策略关闭后下一次会话下发禁用，删盒时回收。helper 在启用时创建 `<box_dir>\virtual` 并仅为沙盒账户授予继承访问权限（`profile`/策略文件/快照仍不可访问）。启用 `virtualization.files` 且 `strategy = "virtualize"` 时同一驱动策略也启用注册表透明虚拟化（未映射 HKLM/HKCR 写/删重定向到沙盒 HKCU `\Software\IsoboxVirtual`，读/枚举与宿主回退合并，显式 `registry_mappings` 优先；`strategy = "deny"` 时拒绝未映射注册表写/删）。强制安装保证发行环境驱动可用；驱动缺失或加载失败时启用策略使会话启动明确失败（fail-closed）。内核驱动（minifilter 文件虚拟化、注册表透明重定向、ICMP callout）按 `docs/v2-kernel-isolation.md` P2-P5 实现，P2-P5 均已通过测试签名 VM / Driver Verifier 验证。
- 网络：出站默认放行；策略可配 deny-all 或 IPv4/IPv6 CIDR / 域名出站白名单，由 helper 按沙盒账户 SID 在 WFP `ALE_AUTH_CONNECT`（V4/V6）上落实；回环按同一条规则处理。allow-list 的 `domains` 为精确主机名（拒绝通配符/IP 字面量/非法标签），在每次应用策略时（建盒、解锁状态下 `save_policy`、每次会话启动）由宿主解析为 A/AAAA 地址并生成 /32 或 /128 permit 规则；解析任一域名失败则整次策略应用失败（fail closed）；DNS TTL/CDN IP 变化后需重新应用策略或开新会话，不覆盖 DoH 内容。入站由 `network.inbound` 控制：默认 `allow-all`，可配 `deny-all` 或 IPv4/IPv6 CIDR 白名单（仅 CIDR，不支持域名）；helper 按监听进程的沙盒账户 SID 在 WFP `ALE_AUTH_RECV_ACCEPT`（V4/V6）上以远端地址匹配落实，回环同样适用（已实测宿主连入沙盒监听端口：默认允许、deny-all 阻断、仅含回环的 allow-list 允许、不含回环的 allow-list 阻断）。ICMP echo 由内核驱动 WFP callout 按沙盒 SID 控制（`docs/v2-kernel-isolation.md` P5）：helper 将同一出站策略（含解析后的域名 IP）转换为 mode + IPv4/IPv6 CIDR 列表，通过 IOCTL `0x0022A00C` 下发给驱动；驱动在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 仅判定 ICMP echo request（v4 type 8 / ICMPv6 type 128）并按 `PsGetCurrentProcessId()` 查进程创建回调维护的 PID -> SID 缓存，`deny-all` 阻断、`allow-list` 仅放行列表中的远端地址（回环同样适用；已实测 IPv4/IPv6 deny-all/白名单/allow-all/REMOVE_BOX 与宿主不受影响），非 echo ICMP 与其他协议不受影响，TCP/UDP 静态 ALE 过滤语义保持不变（真实盒 os-test 已验证 TCP/UDP 回归）。若驱动不可用：保留 v1 行为（TCP/UDP 过滤继续生效、ICMP 不拦截），helper 响应携带 warning，API 发布 `PolicyWarning` 事件明确告知策略未完全生效；驱动拒绝/协议错误则策略应用失败。已知限制：驱动只缓存加载后创建的进程（要求驱动先于盒会话加载），入站 ICMP 与非 echo ICMP 不在过滤承诺内；DNS 解析地址变化后需重新应用策略。TCP/UDP 等套接字流量仍按 SID 正常过滤（已实测 deny-all 拦截非回环 TCP）；入站过滤作用于 `ALE_AUTH_RECV_ACCEPT` 的 TCP/UDP 接收连接，不单独过滤 ICMP。
- 策略字段最小集：文件映射列表、注册表映射列表、自动只读映射 exe 目录开关、网络策略、虚拟化策略（`virtualization.files` 与 `strategy`）、Job 资源限制（内存上限、CPU 速率百分比、最大活动进程数）、注入环境变量、UI 限制开关；磁盘配额/剪贴板细粒度规则放后。
- 会话启动时冻结策略快照，运行中修改只持久化、下次新会话生效（Job 限制也不热改）。
- 会话环境变量：`USERPROFILE`/`APPDATA`/`LOCALAPPDATA`/`TEMP`/`TMP` 指向盒内 profile；`USERNAME` 为沙盒账户名，`USERDOMAIN`/`LOGONSERVER` 固定为本机，`HOMEDRIVE`/`HOMEPATH` 指向盒内 profile，避免宿主身份/家目录路径泄漏进沙盒；宿主环境仅按白名单透传系统级变量（`SystemRoot`/`Path`/`ProgramFiles*`/`COMPUTERNAME` 等），其余宿主变量（可能含凭据、宿主用户路径）一律不进入沙盒；策略 `env` 可在最上层注入/覆盖任意变量。
- 快照的创建/恢复/删除与重置要求无活动会话（均以盒锁判定）。快照 = 对盒数据目录（`profile/` + 盒内存储）的完整独立拷贝，不含元数据/凭据/账户本身；可命名、列出、删除；回滚 = 丢弃当前数据恢复快照点（先复制到盒内 staging 目录并复制原 profile 的 DACL，完成后目录重命名交换，失败保留原 profile）；重置 = 初始空沙盒；提交/导出 = 把盒内指定文件/目录复制到显式宿主目标路径，不自动合并回系统路径。导出允许在会话运行中执行：逐级以 `FILE_FLAG_OPEN_REPARSE_POINT` 打开、遇到 reparse point（含导出目录内部条目）一律拒绝，并在打开句柄上用最终路径校验仍在盒 profile 内，防止并发替换 junction 越界读取；运行时导出是当前文件内容快照，不保证事务一致性。重置或恢复空快照后 profile 缺少 `NTUSER.DAT`，此时 Windows 登录会丢弃 ProfileList 项并回退临时 profile；因此 `start_session` 在登录前检测到缺少该 hive 时，会从系统默认用户模板（`%SystemDrive%\Users\Default`，跳过旧式 junction）重新播种 profile。

## 提权与 helper

- 独立 `isobox-helper.exe`，由库在宿主 exe 同级目录或 `ISOBOX_HELPER` 环境变量处定位；若其路径对当前普通用户可写则拒绝提权并报错；文档要求随 UI 安装包放进 Program Files 等管理员可写目录。
- 固定命令集：建账户 + 重定向 profile + ACL、映射授权/回收、WFP 规则、删盒；经命名管道通信并校验调用方身份；UAC 按需弹出，无常驻服务。高层操作通过 `Batch` 复合命令在一次提权调用内按序执行（遇首个失败即停、禁止嵌套）；建盒失败时 helper 在本次调用内回滚已完成的 `ProvisionBox`，因此建盒/起会话/删盒/策略应用连失败回滚路径也各只触发一次 UAC。
- 删盒流程（helper 提权执行，单次 UAC）：校验无活动会话 → 回收记录映射 ACL（回收失败则中止）→ 按 SID 删 WFP 规则（失败则中止）→ 杀该账户 SID 残留进程 → 删 `ProfileList` 重定向项与默认位置残留 → 删盒目录 → `NetUserDel` 删账户 → 删元数据（`DeleteBox` 命令携带待回收映射路径）。每步幂等、失败可重试；UAC 被拒则不执行删除。
- 删除有活动会话的沙盒返回错误，由调用方先 stop。
- v2 内核态方向（文件/注册表透明虚拟化、ICMP 归属、服务边界评估、驱动/签名/分阶段原型计划与待评审问题）见 `docs/v2-kernel-isolation.md`；当前 v1/os-tests 已覆盖的服务边界：沙盒标准用户账户无法创建 Windows 服务。

## 事件与审计

- 运行期内存事件流（不落盘），多订阅者，事件带单调序号 + 时间戳。
- v1/v2 事件：沙盒/快照生命周期、会话开始/结束、进程 spawn/exit（pid、ppid、可执行路径、退出码）、策略变更、策略降级告警（`PolicyWarning`，如驱动缺失导致 ICMP 策略未完全生效）。根进程 spawn 事件立即发出（ppid 为宿主进程 pid）；子进程通过约 10ms 轮询 Job 进程列表发现，ppid 取自系统进程快照，存活短于轮询间隔的子进程可能漏报 spawn/exit。
- 不做文件/注册表访问审计；网络阻断事件不列为 v1 承诺。

## 测试（严格 TDD）

- 纯逻辑（策略模型、路径校验、映射计算、状态机、事件）单元测试，普通 `cargo test` 随时可跑。
- 真实 OS 集成测试放独立 feature（`--features os-tests`），管理员终端运行，非管理员直接报错不静默跳过。
