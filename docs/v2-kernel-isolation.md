# v2 设计评审：不透明虚拟化、服务隔离与 ICMP

状态：设计已评审确认，进入实现阶段（Rust 驱动 `drivers/isobox-fs-rs/` 已实现 P1 控制设备/策略表与 deny pre-create 回调，P2 文件虚拟化、完整目录枚举合并与 P3 真实盒 ACL 集成已在 Hyper-V Windows 10 19044 测试签名 VM 通过，P4 注册表透明重定向已通过 VM 测试矩阵与 Driver Verifier；P5 WFP ICMP callout 已实现并通过 VM 测试矩阵、真实盒 os-test 与 Driver Verifier；旧 C 原型 `drivers/isobox-fs/` 保留为参考）。v1 已交付显式文件/注册表 ACL 映射、按 SID 的 WFP TCP/UDP 出入站过滤与 Job/ACL 隔离；本文件评估剩余三项需要内核态能力的隔离缺口，并给出分阶段原型计划。结论是：**文件虚拟化与 ICMP 需要自研内核驱动；注册表透明重定向需通过 `CmRegisterCallbackEx` + `STATUS_CALLBACK_BYPASS` 内核回调实现；Windows 服务在当前标准用户模型下已被系统边界阻断**。

评审确认（2026-12-22 更新）：
1. 注册表透明重定向为 v2 必做项（P4 必须交付，不以“显式 ACL 映射 + 拒绝未映射写”替代）。
2. 内核驱动随主程序强制安装（不再是可选组件；驱动缺失时依赖它的策略明确失败，不静默放宽；发行与签名流程随主程序准备）。
3. 文件写入行为做成策略：`virtualization.strategy` 默认 `virtualize`（默认虚拟化所有未显式映射的写/删），可选 `deny`（拒绝策略）；驱动构建/测试使用独立测试签名 VM，不纳入 GitHub 托管 CI。

## 目标与非目标

目标：

- 文件写入虚拟化（opaque redirection）：沙盒对未显式映射路径的写入落入盒内虚拟存储，读/枚举对宿主与虚拟层做合并，`delete`/`rename` 不触碰宿主；显式映射保持 v1 的直写/只读语义。
- 注册表写入虚拟化：与文件同样的按盒隔离语义，至少覆盖 HKLM/HKCU 常用写路径，不改变宿主键。
- ICMP echo 可按沙盒策略阻断（`deny-all` 与白名单生效），同时保留 TCP/UDP 现有 WFP 过滤语义。
- 服务隔离明确边界：沙盒账户不能创建、启动、配置、删除 Windows 服务（v1 已由标准用户权限保证），是否提供“沙盒内虚拟服务管理器”另行评审。
- 驱动缺失或加载失败时降级到 v1 语义并显式报错/告警，绝不静默放宽。

非目标：

- 不引入用户态 API hook / DLL 注入作为隔离边界（可被直接系统调用绕过，且不满足“OS 强制”原则）。
- 不在本阶段实现网络重定向/代理、剪贴板细粒度策略、磁盘配额。
- 不修改现有 v1 策略/事件/helper 协议不兼容部分；新能力以可选策略字段和版本化驱动协议叠加。

## 1. 文件虚拟化（Minifilter）

候选方案对比：

- Minifilter（推荐）：内核回调可在 I/O 路径上重写目标路径/决定最终状态，支持任意进程与系统 API（CreateFile、MemoryMapped、目录枚举、重命名、删除），可沿用现有按账户 SID 识别沙盒进程。需要 WDK、签名与 VM 测试环境。
- ProjFS（用户态投影）：只读投影为主，写入需额外同步层且覆盖不了删除/重命名语义，拒绝。
- Dokan/WinFsp：用户态文件系统，需重定向整盘/挂载点，无法透明拦截对 `C:\...` 的任意写入，拒绝。
- 用户态 hook：违反强制边界，拒绝。

建议架构：

- 驱动 `isobox-fs.sys`（minifilter，altitude 在 FSFilter 范围选定并固定，避开杀软冲突；具体值在原型期用 `fltmc`/微软推荐表确定）。
- 沙盒归属：按进程主令牌 SID（`SeQueryInformationToken(TokenUser)`）匹配 helper 下发的盒策略表；必要时结合 Job/进程创建回调缓存，缓存键为 SID，删盒/策略更新时由 helper 刷新。
- 路径裁决：
  - 仅当策略开启虚拟化且目标不在显式映射白名单、也不在盒 profile 内时拦截写类操作。
  - 写创建/打开：把目标重映射到 `<box_root>/virtual/<volume>/<relative-path>`；打开已有宿主文件写入先 copy-up 内容与基本时间戳/属性；ADS 写入先按需 copy-up 宿主基础文件内容；对宿主目录中不存在的父目录在虚拟层创建；ACL/复杂元数据保真仍待补。
  - 读：虚拟层存在则读虚拟层；虚拟层有删除墓碑则返回 `STATUS_OBJECT_NAME_NOT_FOUND`；否则回退宿主只读。
  - 目录枚举：合并宿主与虚拟目录条目，应用墓碑过滤；需要处理重解析点、短名、大小写（卷不区分大小写）、ADS、目录时间戳。
  - 删除/重命名：只作用于虚拟层；删除宿主可见文件/目录时在虚拟层记录墓碑（tombstone，目录墓碑带隐藏 ADS 流标记以区分承载子墓碑的容器目录），不改宿主；重命名在虚拟层完成，宿主源在源已有墓碑时先 copy-up：目录递归合并可见宿主子树（遵循虚拟覆盖与墓碑，不复活已删项）、文件保留已有虚拟覆盖或重建内容，再创建源墓碑，虚拟目标支持虚拟目录内路径，目标类型校验与宿主一致（不可用文件/目录覆盖已有目录），跨层/越界 fail-closed；失败 rename 撤销本次删除打开创建的占位/墓碑并恢复源可见性；未设置 disposition（或 disposition 失败）的 DELETE 打开在句柄关闭时同样回滚占位/墓碑，已提交删除保留墓碑；未提交 DELETE 句柄打开期间，读取与目录枚举操作忽略本次占位/墓碑并回退宿主视图，其它句柄打开写入会先 copy-up 宿主内容到空占位避免丢数据。
  - 内存映射/节对象：在 Create 阶段完成重定向，避免后续 section 绕过（真实盒 os-test 已验证 mmap 写入落在虚拟层、宿主不变）；禁止通过重解析点逃逸出盒虚拟根（每段校验最终路径在盒内，类似 v1 导出的句柄校验）。
  - 直接 I/O/分页 I/O/oplock/事务（TxF）/硬链接/稀疏文件：需在原型中逐项落测试，不能正确支持的操作显式失败而非放行写入宿主；其中硬链接创建与 TxF 事务创建均已 fail-closed（硬链接按 profile 白名单/宿主拒绝，事务在 pre-create 通过 `IoGetTransactionParameterBlock` 检测返回 `STATUS_NOT_SUPPORTED`）；稀疏文件支持虚拟层创建/写入，宿主稀疏文件 copy-up 保留内容与 `FILE_ATTRIBUTE_SPARSE_FILE`（按区间空间优化待做）。
- 安全不变量：驱动只允许把写重定向到 helper 为该 SID 指定的盒根目录；所有路径规范化在驱动内完成；不因路径过长、`..`、重解析点、设备路径（`\\?\`）逃逸；profile 与虚拟存储内 junction 的目标按最终宿主路径虚拟化，启用文件策略时硬链接仅允许源/目标均在盒 profile 内，其他 `FileLinkInformation*` 请求拒绝以防绕过路径虚拟化；策略表只接受 helper 通过受保护控制端口下发的数据。

## 2. 注册表虚拟化

关键事实与风险：

- 注册表没有文件系统 minifilter 那样的公开“透明路径重写/合并”直接重写接口，但 `CmRegisterCallbackEx` 支持在 pre 回调中自行调用 `Zw*Key` 操作并把结果写入 `REG_*_KEY_INFORMATION`（`ResultObject`/`GrantedAccess`/`Disposition` 或输出结构），返回 `STATUS_CALLBACK_BYPASS` 由回调接管该操作；后续对已映射虚拟键句柄的操作通过 callback object context 标记直通，避免二次重定向。
- 实现要点：按调用线程/进程令牌 SID 匹配盒策略；虚拟键存储放在该沙盒账户 HKCU hive 内（随盒 profile 快照/重置/删除），通过 `OBJ_FORCE_ACCESS_CHECK`/调用方上下文校验避免 confused deputy；处理 create/open、query/set/delete value、enumerate key/value 合并、delete/rename key、query key info 与事务；输入指针在 `try/except` 下 probe；输出缓冲正确填写长度与状态。
- 原型范围：先覆盖单一 HKLM 测试键的 create/open/query/set/delete/enumerate，再扩展 HKCR/HKLM 常用路径；完整原型需 Driver Verifier、并发与恶意句柄/缓冲区压力测试，并与显式 `registry_mappings`（只读/读写）优先规则整合。

## 3. ICMP 与网络驱动

v1 实测结论：`IcmpSendEcho` 经内核 NSI/nsiproxy 事务发出，在 WFP `ALE_AUTH_CONNECT` 层归因为 SYSTEM，现有按 SID 的 ALE 过滤无法匹配沙盒，且现有 TCP/UDP 过滤在 `ALE_AUTH_CONNECT`/`ALE_AUTH_RECV_ACCEPT` 已工作正常。

原型方向：

- WFP callout 驱动（如 `isobox-wfp.sys`）在 ICMP echo 离开协议栈的路径上做归属识别。需先验证可行归因点：`FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 上 ICMP 包是否携带可用的进程/请求上下文；若没有，则尝试拦截 NSI 设备请求（`\Device\Nsi`）并只对 ICMP echo 类请求按 SID 决策，同时确保不破坏路由查询/TCP/UDP 所用 NSI 请求。两条路线都必须做原型并测出 False positive/negative。
- 策略语义：`deny-all` 阻断沙盒 ICMP echo；allow-list 仅放行到已解析地址/域名 IP；入站 ICMP 语义在驱动前先文档化为“不承诺”，避免与 TCP/UDP 入站策略混淆。
- 若驱动不可用：保留 v1 行为（TCP/UDP 过滤生效，ICMP 不拦截），并在应用策略返回/事件中明确告知策略未完全生效，绝不宣称已阻断 ping。可为仅需“禁止 ping”场景提供可选强策略：在沙盒内禁用 `iphlpapi` 不可行（可被绕过），因此不提供虚假保证。

## 4. Windows 服务

- v1 标准用户账户已由 SCM 权限阻止创建/启动/配置/删除系统服务；已新增管理员 os-test 验证沙盒内 `sc create` 无法创建服务（测试后校验服务不存在）。
- “沙盒内虚拟服务”价值有限且风险高（需要模拟 SCM/驱动/服务宿主），建议 v2 不实现；若未来需要沙盒内后台进程，使用 Job 托管的普通用户进程即可。

## 驱动与 helper 的进程/权限模型

- helper 仍是唯一提权入口（单次 UAC 批量操作）；驱动服务/驱动安装由 helper 以管理员身份完成并校验驱动签名路径安全（同 helper 自身白名单规则）。
- 控制接口：使用 minifilter communication port / 设备 IOCTL，ACL 仅允许 SYSTEM/Administrators/helper；校验调用方令牌与消息完整性，协议带版本号与 nonce/session，下发的策略按 SID 精确匹配，盒删除时清理对应虚拟层与内存表。
- 生命周期：驱动随主程序强制安装；加载失败/版本不匹配 → helper 返回可诊断错误，启用虚拟化的策略 fail-closed；驱动崩溃不得导致宿主蓝屏（原型阶段用 Driver Verifier/压力测试，并在 VM 验证）。
- 构建与签名：需要 WDK + 测试签名 VM；GitHub Actions 托管 runner 无法加载测试签名驱动，驱动测试仅能在本地/专用 VM 跑。生产分发需要 EV/WHQL 签名与安装器改造，未完成前不随 crate 默认构建发布。

## 分阶段计划与退出标准

| 阶段 | 交付 | 退出标准 |
| --- | --- | --- |
| P0（本次） | 本设计评审、服务边界 OS 测试、v1 降级语义确认 | 评审确认路线与优先级 |
| P1 | 用户态控制协议与 fail-closed 降级已实现（`src/driver.rs`、helper `ApplyVirtualizationPolicy`、`virtualization.files` 策略、`virtualization.json` 状态跟踪）；Rust 内核 minifilter 已实现并通过 Hyper-V Win10 19044 测试签名 VM 验证（2026-12-22）：`fltmc filters` 显示 `isobox-fs` altitude 370000/3 instances、控制设备 ACL 拒绝沙盒用户、IOCTL 策略表与畸形/未知请求处理、deny pre-create 回调、I/O 策略移除、`sc stop/start` 卸载与重载均通过；helper 驱动安装/启动/卸载与版本握手（`0x0022A010`、协议 v2/ICMP v1）已在 VM 通过，启用虚拟化时自动确保驱动运行，运行中镜像不一致 fail-closed；共享 `drivers/isobox-driver-core/` 协议/SID/路由/ICMP 逻辑有宿主机测试；`build.ps1` 可复现构建；旧 C 原型 `drivers/isobox-fs/` 保留参考 | VM 上可加载/卸载；控制端口仅 helper 可访问；无签名测试环境可复现构建步骤（已满足） |
| P2 | 文件虚拟化 MVP：单一测试目录树写重定向/读合并/枚举/删除墓碑；路由/作用域核心 `isobox-driver-core/src/virt.rs`（Rust + 宿主机测试）已完成；Rust 驱动 deny 策略 pre-create 回调已在 VM 验证（SID 匹配 + NT 路径转换 + 拒绝未映射/盒内部/只读映射写与删除；盒 profile/读写映射放行、沙盒读未映射已有文件放行）；virtualize 策略已实现并在 VM 验证：未映射写重定向到 `<box_dir>\virtual\<Drive>\...`、虚拟父目录自动创建、读虚拟层优先/墓碑隐藏/宿主回退、删除写墓碑且宿主不变、目录创建与虚拟独有目录枚举、映射/profile/盒内部规则及 `REMOVE_BOX` 清理；完整目录枚举合并（虚拟+宿主条目合并、墓碑过滤、通配符过滤、bulk 多条目与 `SL_RETURN_SINGLE_ENTRY` 跨查询 backlog/pending，虚拟/墓碑目录按盒卷 instance 查询）已实现并在 VM 与 Driver Verifier Standard Flags 下验证通过（load 1 / unload 1，无 bugcheck）；文件/目录 rename（`IRP_MJ_SET_INFORMATION`、宿主 copy-up、源墓碑、虚拟/虚拟目录目标、`SL_OPEN_TARGET_DIRECTORY`、name provider 回调）、目录删除墓碑/祖先隐藏、删除后重建边界语义、失败 rename 源回滚、DELETE 打开未提交关闭回滚、墓碑/覆盖感知的 rename copy-up 合并及 reparse/junction/硬链接边界（junction 目标虚拟化、硬链接创建 fail-closed）已实现并通过真实盒 VM os-test 及 Driver Verifier Standard Flags（修复卸载 Pool Tracking 0xC4(0x62) 泄漏后无 bugcheck；TxF 事务创建经 `IoGetTransactionParameterBlock` 检测并 fail-closed；稀疏文件虚拟化与宿主 copy-up 保留属性/内容及空洞未分配布局；非盒卷 host 路径虚拟化/删除/rename copy-up 合并经临时 VHD VM 验证；多盒并发虚拟写隔离与多盒并发注册表虚拟化隔离测试通过；oplock Level 2 与 Level 1/Batch/Filter + break ack 通过；宿主 HIDDEN/SYSTEM 属性与 DACL（宿主 ACE + 沙盒 full-control ACE）copy-up 保留通过；长路径/`..` 穿越/200 轮 soak 性能基线通过；并于 2026-12-23 在 Driver Verifier Standard Flags 下完成全量矩阵复扫（注册表/ICMP 与 29 项 os-test，覆盖 ACL DACL copy-up、长路径/穿越/soak、非 echo ICMP、多盒压力与防火墙共存，load 32 / unload 32，无 bugcheck，清理完成）） | VM 矩阵测试通过；宿主文件哈希不变；Driver Verifier 无错误；性能基线可接受 |
| P3 | 文件虚拟化完整策略接入（helper 下发、策略字段、事件、降级；协议 v2 已携带文件/注册表映射与 strategy）：helper `ApplyVirtualizationPolicy` 在启用时创建 `<box_dir>\virtual` 并对沙盒账户授予继承 full control（拒绝非目录/reparse 点）；真实盒 os-test（`real_box_virtualizes_unmapped_writes_with_driver` + GUI 子系统探测进程 `isobox-virt-probe`）已在 Hyper-V Win10 19044 测试签名 VM 通过，覆盖虚拟写/读回退/删除墓碑、宿主不变、虚拟目录 ACL 与删盒清理；`cargo test -p isobox`（含无驱动 fake-driver 用例）全绿 | 真实盒 os-tests 在 VM 通过；驱动缺失时 v1 测试全绿（已满足） |
| P4 | 注册表透明虚拟化（必做）：路由核心 `isobox-driver-core/src/reg_virt.rs`（HKCU 自有 hive、显式映射优先/RO 拒绝、HKLM/HKCR 虚拟键与键/值墓碑路径、原生路径转换与访问分类）；内核 `CmRegisterCallbackEx` 回调实现 `RegNtPreCreateKeyEx/PreOpenKeyEx` 的 `STATUS_CALLBACK_BYPASS` 重定向（虚拟存储位于沙盒 HKCU `\Software\IsoboxVirtual`）、对象上下文清理、值查询/枚举与子键枚举合并、`RegQueryInfoKey`/`KEY_CACHED_INFORMATION` 合并计数与最大长度、`NtQueryKey(KeyNameInformation)` 返回宿主原生键路径、`NtQueryKey` class 0/1（`KEY_BASIC_INFORMATION`/`KEY_NODE_INFORMATION`）保留宿主时间戳/TitleIndex/Class 与叶名、class 5–9（Flags/Virtualization/HandleTags/Trust/Layer）宿主优先回退虚拟存储、`QueryMultipleValueKey` 合并读取与缓冲语义、`RegRenameKey` 宿主子树 copy-up/墓碑/冲突与上下文更新、值/键删除与墓碑、安全描述符虚拟键独立存储、事务化虚拟访问 fail-closed（`STATUS_NOT_SUPPORTED`）、hive load/save/restore/replace/unload 对策略 SID fail-closed（`STATUS_ACCESS_DENIED`，特权账户 VM 验证）、相对 `CompleteName` 解析、预定义根键 `MAXIMUM_ALLOWED` 直通；已在 Hyper-V Win10 19044 VM 通过注册表测试矩阵，并在后续文件边界语义修复后随新增路径复跑 Driver Verifier Standard Flags（无 bugcheck）。当前原型限制：事务化虚拟操作为 fail-closed 未实现完整语义、load/save 未覆盖，未做并发/恶意指针压力测试 | 透明重定向可用；不稳定性/兼容性风险测试通过（原型矩阵通过，完整加固待续） |
| P5 | ICMP callout：策略判定核心 `isobox-driver-core/src/icmp.rs`（allow-all/deny-all/CIDR v4/v6 白名单 + `SET_ICMP_POLICY` 版本 1 线格式解析）；驱动 `wfp.rs` 在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 注册内核 callout 与 WFP 过滤（协议 ICMP/ICMPv6），`PsSetCreateProcessNotifyRoutineEx` 维护 PID -> SID 缓存，驱动加载时通过 `ZwQuerySystemInformation` 枚举预热已存在进程的缓存，`PsGetCurrentProcessId()` 归因沙盒进程（实测 ALE metadata 的 processId 为 SYSTEM、outbound transport 当前线程 PID 为发起进程），判定 ICMP 策略主体查询类型（v4 type 8/10/13/15/17、v6 type 128/139）与远端 IPv4/IPv6 地址，错误/应答/ND/MLD 放行；helper 通过新 IOCTL `0x0022A00C` 下发 SID/mode/CIDR（含解析后的域名 IP），驱动缺失时保留 v1 行为并在 helper 响应与 API `PolicyWarning` 事件中明确降级警告；已在 Hyper-V Win10 19044 VM 通过 C 测试矩阵（v4/v6 deny-all/allow-list/allow-all/REMOVE_BOX/宿主不受影响、已存在进程预热阻断）、真实盒 os-test（helper + GUI 探测进程，含 TCP/UDP 回环回归、多盒并发策略更新隔离、6 轮并发压力与 Windows Firewall 第三方 WFP 共存及无驱动降级）与 Driver Verifier Standard Flags（含驱动卸载/重载，无 bugcheck）。当前限制：不承诺入站/非 echo ICMP | 能按 SID 区分沙盒 ICMP echo；TCP/UDP 回归全绿；失败时明确降级报告（已满足） |

## 评审结论（已确认）

1. 注册表透明重定向列为 v2 必做（P4）。
2. 内核驱动随主程序强制安装。
3. 写入策略做成策略：默认 `strategy = "virtualize"`，可选 `strategy = "deny"`。
4. 驱动构建/测试使用独立测试签名 VM，不纳入 GitHub 托管 CI；生产签名流程随主程序发布准备。
