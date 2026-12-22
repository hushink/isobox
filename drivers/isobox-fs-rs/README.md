# isobox-fs-rs (Rust 内核 minifilter)

随主程序强制安装的内核驱动（按评审结论；当前尚未发布签名产物），使用 `windows-drivers-rs` 的 WDM 模式实现，不在根 Cargo workspace 与 CI 中构建。共享的 `no_std` 纯逻辑位于 `../isobox-driver-core/`。

## 已实现

- 以 altitude 为基础注册 minifilter（`FltRegisterFilter` / `FltStartFiltering` / `FltUnregisterFilter`），注册 `IRP_MJ_CREATE`、`IRP_MJ_SET_INFORMATION`、`IRP_MJ_DIRECTORY_CONTROL` 与 `IRP_MJ_CLEANUP` 回调；并以 `CmRegisterCallbackEx` 注册注册表回调（altitude 370000）。
- 创建控制设备 `\Device\IsoboxControl` / 符号链接 `\DosDevices\IsoboxControl`，SDDL 仅允许 `SYSTEM` 与 `Administrators` 完全访问。
- 处理 IOCTL `0x0022A004`（`SET_BOX_POLICY`）、`0x0022A008`（`REMOVE_BOX`）、`0x0022A00C`（`SET_ICMP_POLICY`）与 `0x0022A010`（`QUERY_DRIVER_VERSION`）；前两者载荷与 `crates/isobox/src/driver.rs` 的协议 v2 一致（UTF-16LE、文件/注册表映射列表、strategy 标志），ICMP 策略使用独立的版本 1 线格式（box_id、SID、mode、CIDR 列表），版本查询返回协议版本 2 与 ICMP 协议版本 1。
- 驱动安装/卸载与版本校验由 helper 完成：以 helper 同级的 `isobox-fs.sys` 为源（校验普通非 reparse 文件与路径不可被普通用户写入），通过 SCM 注册 `isobox-fs` 服务（`FSFilter Activity Monitor`、依赖 `FltMgr`、altitude 370000），复制到 `System32\drivers` 后启动并查询版本；启用 `virtualization.files` 时自动确保驱动运行；服务运行中镜像不一致拒绝静默升级；`--uninstall-driver` 停止并删除服务与镜像。
- 策略按调用方二进制 SID 匹配；`IRP_MJ_CREATE` pre 回调实现 **deny 策略**：识别写类 create，把策略路径经 `FltGetVolumeFromName`/`FltGetVolumeName` 转为 NT 设备路径，允许盒 profile 与读写映射、拒绝未映射/盒内部/只读映射/系统关键路径的写与删除。
- `virtualize` 策略（`files` 且非 `deny_writes`）：
  - 未映射写入重定向到 `<box_dir>\virtual\<Drive>\...`（经 `IoReplaceFileObjectName` + `STATUS_REPARSE`），并按需创建虚拟父目录；盒内部/只读映射仍拒绝，profile/读写映射直通；打开已有宿主文件写入（`FILE_OPEN`/`FILE_OPEN_IF`）时先 copy-up 宿主内容及 `FileBasicInformation`（时间戳/属性）再重定向；copy-up 通过 `FltQuerySecurityObject` 读取宿主 OWNER/GROUP/DACL，构造自相对保护 DACL（保留宿主 ACE 并在最前注入沙盒 SID 的 `FILE_ALL_ACCESS` ACE）后经 `FltSetSecurityObject` 写入虚拟文件（宿主 OWNER/GROUP 若因沙盒令牌权限不足则回退保留虚拟默认值，DACL 失败则 copy-up 失败）；宿主稀疏文件（`FILE_ATTRIBUTE_SPARSE_FILE`）copy-up 后通过 `FltFsControlFile(FSCTL_SET_SPARSE)` 在虚拟文件上恢复稀疏属性，并按块跳过全零区间（显式偏移写非零块 + `FileEndOfFileInformation`），保留稀疏空洞不占虚拟存储空间；ADS 写入前先按需 copy-up 宿主基础文件内容，ADS 创建/覆盖/删除均在虚拟层完成，宿主不变；
  - 未映射读取：虚拟文件优先 → 墓碑隐藏（`STATUS_OBJECT_NAME_NOT_FOUND`）→ 宿主回退；
  - 未映射删除：删除虚拟副本；若宿主存在同名文件则创建 `<box_dir>\virtual\.tombstones\<Drive>\...` 墓碑，宿主文件保持不变；
  - 虚拟存储路径内部 I/O 使用直通白名单，避免自身重定向递归；规范化名称查询失败时回退 `FLT_FILE_NAME_OPENED`（支持宿主父目录尚不存在的深层新路径）；
  - 目录创建重定向；`IRP_MJ_DIRECTORY_CONTROL` pre/post 合并宿主与虚拟目录条目并过滤墓碑，按目录文件句柄在 `IRP_MJ_CLEANUP` 清理状态；同时支持 bulk 多条目查询与 Win32 `FindFirstFileW`/`FindNextFileW` 的 `SL_RETURN_SINGLE_ENTRY` 模式（跨多次查询从 backlog/pending 逐个输出，并在 `STATUS_NO_MORE_FILES` 时继续返回虚拟条目）；虚拟/墓碑目录查询使用盒目录所在卷的 filter instance（`FltGetVolumeFromName` + `FltGetVolumeInstanceFromName`）；
  - 删除支持文件与目录：按 `FILE_DIRECTORY_FILE`/`FILE_NON_DIRECTORY_FILE` 及宿主/虚拟类型校验返回 `STATUS_NOT_A_DIRECTORY`/`STATUS_FILE_IS_A_DIRECTORY`，为宿主目录创建带 `:$isobox_dir_tombstone` 隐藏 ADS 流标记的目录墓碑与虚拟占位（区分真实目录墓碑与仅用于承载子墓碑的容器目录，避免与宿主同名文件冲突）；虚拟读/枚举对目录墓碑祖先隐藏宿主子树；删除后重建同名文件/目录保持宿主旧内容与子项隐藏；DELETE 访问打开创建的墓碑/占位按句柄生命周期跟踪：`FileDispositionInformation`/`FileDispositionInformationEx` 通过 pre/post set-information 仅在系统调用成功后标记 committed（`FILE_DELETE_ON_CLOSE` 创建直接标记），未提交删除的句柄关闭时清理占位与墓碑恢复宿主可见性（含共享模式禁止其他打开的场景，通过当前句柄 `FltQueryInformationFile` 判断空文件并设置 disposition delete）；在未提交 DELETE 句柄仍打开期间，读取与目录枚举忽略本次创建的虚拟占位/墓碑并回退宿主只读视图；此时其它句柄对宿主文件打开写入会先以宿主内容 copy-up 覆盖空占位再写入（避免丢失已有宿主内容）；
  - `IRP_MJ_SET_INFORMATION` 拦截 `FileRenameInformation`(10)/`FileRenameInformationEx`(65)，优先从 `FileObject->FileName`（含卷相对路径与 `RootDirectory` 句柄解析）确定源/目标路径；虚拟源仅允许虚拟目标（VirtualWrite），宿主源 rename 在源已有墓碑时先 copy-up：目录按虚拟层合并语义递归复制宿主可见子树（跳过子项/嵌套墓碑，保留已有虚拟覆盖与删除后重建的虚拟目录，不复活已删宿主内容）；文件仅在本次删除打开新建空占位时复制宿主内容，已有虚拟覆盖或重建文件保持不变；随后创建源墓碑并在虚拟层用 `FltSetInformationFile` 完成 rename；目标类型校验与宿主一致（文件/目录均不可覆盖已有目录返回 `STATUS_ACCESS_DENIED`，文件覆盖文件与目录覆盖文件需 replace 位，否则 `STATUS_OBJECT_NAME_COLLISION`），跨层/越界 fail-closed；删除打开期间创建的墓碑/虚拟占位按规范化虚拟路径跟踪，rename 提前失败（目标冲突/类型不匹配/路径不支持等）时撤销本次占位与墓碑、恢复源可见性，成功或失败后消费状态；`SL_OPEN_TARGET_DIRECTORY` 目标父目录打开按宿主可见性降权直通或重定向到虚拟目录，支持 rename 到虚拟目录内；当宿主路径位于盒目录以外的卷（虚拟存储仍位于盒所在卷）时，rename 目标父目录打开会重定向并在虚拟存储中建立对应父目录，使 `NtSetInformationFile` 的同卷校验通过并进入 rename 回调；按 Filter Verifier 要求注册 name provider 回调（`GenerateFileName`/`NormalizeNameComponent`/上下文清理），支持重定向后文件对象名称查询；profile 内 junction 与虚拟存储内 junction 目标均按解析后的宿主路径虚拟化，不逃逸到宿主；`IRP_MJ_SET_INFORMATION` 的 `FileLinkInformation`/`FileLinkInformationEx` 仅允许源与目标均位于盒 profile 内的硬链接（宿主直写安全路径）；其他路径（含源/目标任一在 profile 外）及 bypass access check 变体在启用文件策略时 fail-closed 返回 `STATUS_ACCESS_DENIED`，防止沙盒通过硬链接绕过路径虚拟化；启用文件策略时，携带 TxF 事务的创建请求在 pre-create 阶段通过 `IoGetTransactionParameterBlock` 检测并 fail-closed 返回 `STATUS_NOT_SUPPORTED`（不执行任何虚拟存储或宿主写入），避免非事务虚拟存储破坏事务提交/回滚语义。
- 注册表虚拟化（启用策略且 `strategy = "virtualize"` 时生效；`strategy = "deny"` 时未映射写/删返回 `STATUS_ACCESS_DENIED`、读走宿主）：
  - `RegNtPreCreateKeyEx`/`RegNtPreOpenKeyEx` 将 HKLM/HKCR 未映射键路由到 `\Registry\User\<sid>\Software\IsoboxVirtual\{Keys,.tombstones,ValueTombstones}\HKLM\...`（在沙盒账户自己的 HKCU hive 内，随盒 profile 快照/删除）；支持相对 `CompleteName`（通过 `CmCallbackGetKeyObjectIDEx` 拼接 `RootObject` 路径）；显式 `registry_mappings` 优先（只读映射拒绝写/删，读写映射直通宿主）；HKCU 自有 hive 直通；根键的 `MAXIMUM_ALLOWED` 探测直通避免破坏 Win32 预定义根句柄转换；
  - 虚拟键句柄通过 `CmSetCallbackObjectContext` 附加路径上下文并在 `RegNtCallbackObjectContextCleanup` 释放；`RegNtPreQueryValueKey`/`RegNtPreEnumerateValueKey`/`RegNtPreEnumerateKey` 合并虚拟与宿主值/子键并过滤值墓碑/键墓碑；`RegNtPreSetValueKey` 清除值墓碑；`RegNtPreDeleteValueKey` 删除虚拟值或创建值墓碑；`RegNtPreDeleteKey` 在无子键时创建键墓碑并交由系统删除虚拟键；删除宿主可见键后重建同名虚拟键时旧宿主值/子键保持隐藏；
  - 合并查询：`RegNtPreQueryKey` 的 `KEY_FULL_INFORMATION` 与 `KEY_CACHED_INFORMATION` 按虚拟/宿主合并结果返回子键与值数量、最大子键/值名长度与最大值数据长度；`KEY_NAME_INFORMATION`（`NtQueryKey`）返回虚拟化后的宿主原生路径（如 `\REGISTRY\MACHINE\SOFTWARE\...`），不泄露 `\Software\IsoboxVirtual` 内部存储路径；`KEY_BASIC_INFORMATION`/`KEY_NODE_INFORMATION`（`NtQueryKey` class 0/1）在宿主未被墓碑隐藏时保留宿主的时间戳、TitleIndex、Class 与叶名（虚拟键句柄同样返回宿主元数据，纯虚拟键回退虚拟存储），避免暴露虚拟存储占位的空 Class/时间戳；`KEY_FLAGS_INFORMATION`/`KEY_VIRTUALIZATION_INFORMATION`/`KEY_HANDLE_TAGS_INFORMATION`/`KEY_TRUST_INFORMATION`/`KEY_LAYER_INFORMATION`（class 5–9）同样按宿主优先（未墓碑化）回退虚拟存储返回，保留宿主键标志（如 `REG_OPTION_VOLATILE`），不支持的类返回系统原始状态（如 class 9 的 `STATUS_INVALID_PARAMETER`）；`RegNtPreQueryMultipleValueKey` 按虚拟优先、宿主回退、墓碑过滤合并读取多个值（含用户缓冲探测与容量不足返回 `STATUS_BUFFER_OVERFLOW`）；
  - 键重命名：`RegNtPreRenameKey` 对虚拟键校验目标冲突（返回 `STATUS_OBJECT_NAME_COLLISION`）、把可见宿主子树按虚拟覆盖/墓碑语义递归 copy-up 到虚拟键（限制深度/节点数）、为旧宿主键创建墓碑、更新对象上下文路径后交由 CM 在虚拟存储中完成重命名；纯虚拟键直接重命名，宿主保持不变；
  - 安全描述符与事务：安全描述符的读写作用于虚拟键存储本身（不与宿主键合并，宿主安全描述符不受沙盒修改影响）；对需要虚拟化的路径，携带事务的创建/打开请求 fail-closed 返回 `STATUS_NOT_SUPPORTED`，避免非事务虚拟存储与回滚语义不一致；对启用了文件策略的沙盒 SID，`RegNtPreLoadKey`/`RegNtPreUnLoadKey`/`RegNtPreRestoreKey`/`RegNtPreSaveKey`/`RegNtPreReplaceKey` 一律 fail-closed 返回 `STATUS_ACCESS_DENIED`（特权账户也无法通过 hives 绕过虚拟化层）；
  - 当前原型限制：事务化虚拟访问不支持（fail-closed）、load/save 等通知未覆盖；HKCR 路径在原生层归并到 `HKLM\SOFTWARE\Classes`；仅单键/单用户测试矩阵与 Driver Verifier 验证，未做并发/恶意句柄压力测试。
- ICMP echo callout（P5）：
  - 驱动加载时通过 `PsSetCreateProcessNotifyRoutineEx` 在 PASSIVE_LEVEL 维护 PID -> 主令牌 SID 链表缓存（进程退出删除、卸载清空；`ExAllocatePool2` 非分页池），并在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 注册内核 callout 对象（`FwpsCalloutRegister0` + 内核 `FwpmEngineOpen0`/`FwpmCalloutAdd0`/`FwpmFilterAdd0`，协议条件 ICMP=1 / ICMPv6=58，动态 WFP 会话，随驱动卸载删除并注销）；
  - `classifyFn` 在 DISPATCH_LEVEL 运行：使用 `PsGetCurrentProcessId()` 查 PID->SID 缓存（实测 outbound transport 层当前线程 PID 为发起进程，而 ALE metadata 的 processId 归因为 SYSTEM 且无 SID），对 ICMP 策略主体类型（IPv4 echo request 8、router solicitation 10、timestamp 13、information 15、address mask 17；IPv6 echo request 128、node information query 139；核心分类 `isobox-driver-core::icmp::is_policy_icmp_v4/v6`）读取远端 IPv4（`FWP_UINT32` 按大端转字节序）或 IPv6（`FWP_BYTE_ARRAY16`）地址，按 SID 匹配 `SET_ICMP_POLICY` 下发的 allow-all/deny-all/allow-list CIDR 策略（核心判定复用 `isobox-driver-core::icmp`），不允许时以 `FWP_ACTION_BLOCK` 终止；ICMP 错误/应答报文、IPv6 ND/MLD 等链路控制报文与其他协议直接放行；无策略或宿主进程默认放行；标准沙盒账户的 raw ICMP 发送由 Windows 限制返回 `WSAEACCES`；
  - 进程缓存预热：驱动加载时在 PASSIVE_LEVEL 通过 `ZwQuerySystemInformation(SystemProcessInformation)` 枚举已有进程，`PsLookupProcessByProcessId` 后查询主令牌 SID 写入 PID->SID 缓存；之后由 `PsSetCreateProcessNotifyRoutineEx` 覆盖新创建/退出进程，因此驱动加载前已存在的沙盒进程同样受 ICMP 策略约束；
  - 已知限制：入站 ICMP 不在过滤范围内，ICMP 非 echo 类型不拦截；策略按 SID 生效，删盒通过 `REMOVE_BOX` 同时清除文件/注册表与 ICMP 策略。
- `isobox-driver-core` 中的纯逻辑均有宿主机单元测试：
  - `wire`：协议 v2 解析与校验；
  - `sid`：SID 字符串到二进制 SID；
  - `virt`：文件虚拟化路由与 `<box_dir>\virtual\<Drive>\...`、墓碑路径构造；
  - `reg_virt`：P4 注册表路由、访问掩码分类、原生路径转换与 `<virtual_base>\Keys\<HKLM|HKCR>\...`、键/值墓碑路径构造；
  - `icmp`：P5 ICMP CIDR/模式判定与 `SET_ICMP_POLICY` 版本 1 线格式解析/校验；
  - `precreate`：写类 create 分类与 deny 策略路径判定；
  - `dir_enum`：目录查询类布局解析、宿主/虚拟条目合并、墓碑过滤去重、容量跨查询与 single-entry backlog/pending 排空。

## VM 验证结果（2026-12-22）

已在 Hyper-V Gen2 VM（Windows 10 Enterprise Evaluation 10.0.19044 x64）中完成运行时验证：开启 testsigning、关闭 Secure Boot，使用自签名测试证书（安装到 `LocalMachine\Root` 与 `TrustedPublisher`）签名驱动，以 `type= filesys` 服务加载，注册 minifilter 实例（`DefaultInstance` + `Altitude = 370000` + `Flags = 0`），`fltmc filters` 显示 `isobox-fs` altitude `370000`、3 个实例。

运行时测试全部通过：

- 畸形 `SET_BOX_POLICY` 拒绝（`ERROR_INVALID_PARAMETER`）、未知 IOCTL 拒绝。
- deny 策略（`files` + `deny_writes`）针对沙盒标准用户：
  - 盒 profile 写入/删除允许；
  - 盒内部 `policy.toml` 写入/新建/删除拒绝（`ERROR_ACCESS_DENIED`）；
  - 读写映射写入/删除允许；只读映射写入/删除拒绝；
  - 未映射路径写入/删除拒绝，未映射已有文件读取允许；
  - 沙盒用户打开 `\\.\IsoboxControl` 被拒绝。
- virtualize 策略（`files` 且非 `deny_writes`）针对沙盒标准用户：
  - 未映射写入落到虚拟存储而非宿主，宿主文件保持原内容；虚拟读取优先，虚拟删除后墓碑隐藏宿主文件且宿主文件不变；
  - 深层新路径与虚拟目录内写入成功（虚拟父目录自动创建，宿主目录不创建）；目录创建成功；目录枚举合并验证通过：虚拟独有目录/深层虚拟条目可见、宿主目录条目可见、墓碑条目隐藏、虚拟覆盖宿主同名文件只呈现一条、已删虚拟条目消失、通配符过滤同时应用于宿主与虚拟/墓碑条目；跨卷合并实现按盒卷 instance 查询（VM 当前仅单卷验证）；
  - profile 直通、盒内部拒绝、读写映射直通、只读映射拒绝、控制设备拒绝。
- 管理员侧验证宿主/虚拟存储/墓碑文件存在性与内容，并验证 `REMOVE_BOX` 后恢复宿主直写；`sc stop isobox-fs` 成功卸载并从 `fltmc filters` 消失。
- 注册表虚拟化（`run-registry` 测试矩阵）针对沙盒标准用户全部通过：创建虚拟键/值并读回；宿主键写覆盖与虚拟读优先、宿主值回退；创建虚拟子键与宿主子键枚举合并、值枚举去重与合并；`RegQueryInfoKey` 合并计数/最大长度、`NtQueryKey(KeyCachedInformation)` 合并计数/最大长度（初始、值墓碑后与子键墓碑后）与 `RegQueryMultipleValuesW` 合并读取、小缓冲 `ERROR_MORE_DATA` 所需长度、墓碑值缺失语义，以及 `NtQueryKey(KeyNameInformation)` 对虚拟键/宿主覆盖键均返回虚拟化后的宿主原生键路径；`RegRenameKey` 宿主可见键 rename（递归 copy-up 值/子键、旧宿主墓碑、新键可读、宿主不变）、纯虚拟键 rename 与目标冲突 `ERROR_ALREADY_EXISTS`；安全描述符 `RegSetKeySecurity`/`RegGetKeySecurity` 虚拟键独立存储且宿主 DACL 不变；`RegCreateKeyTransactedW` 虚拟路径返回 `ERROR_NOT_SUPPORTED` 且不产生键；删除虚拟值/宿主值墓碑/宿主子键/虚拟键/宿主键墓碑并在删除后重建同名键隐藏旧宿主值；只读映射读写拒绝、读写映射宿主直写、HKCU 自有 hive 写；虚拟存储 `Keys/.tombstones/ValueTombstones` 结构校验；`REMOVE_BOX` 后恢复宿主视图且未映射写被拒绝；
- 真实盒 os-test（helper 创建 `<box_dir>\virtual` 并授予继承 ACL）在启用注册表虚拟化驱动下复测通过。
- ICMP callout（`run-icmp` 测试矩阵）针对沙盒标准用户与宿主验证通过：畸形/版本错误/带 CIDR 的 deny 策略被拒绝；`deny-all` 阻断 IPv4 `127.0.0.1`/`127.0.0.2` 与 IPv6 `::1` 的 ping 而宿主 ping 不受影响；`allow-list 127.0.0.2/32` 仅放行该地址并阻断 `127.0.0.1` 与 `::1`；`allow-list 127.0.0.0/8` 放行 IPv4 回环；`allow-list ::1/128` 仅放行 IPv6 回环；`deny-all -> allow-all` 更新与 `REMOVE_BOX` 后恢复放行；进程创建通知缓存命中且无 token 查询失败；另外在驱动停止期间预启动沙盒探测进程、再启动驱动并下发 `deny-all`，验证驱动加载时预热已存在进程缓存后该进程 ping 被阻断（`icmp_warmup_pending_process_blocked`）。真实盒 os-test（helper 下发策略 + GUI 子系统探测进程）验证 allow-all/deny-all/CIDR/域名 `localhost` 解析地址/IPv4/IPv6 策略及 TCP/UDP 回环过滤回归全部通过；无驱动时 deny-all 下 ICMP 按 v1 保持放行、TCP 过滤仍生效，API 发出 `PolicyWarning` 事件并在 helper 响应中携带降级告警。
- Driver Verifier（Standard Flags：Special pool、Force IRQL checking、Pool tracking、I/O verification、Deadlock detection、Security checks、Miscellaneous checks、DDI compliance checks）针对 `isobox-fs.sys` 启用后重启并重跑 deny + virtualize + ICMP 测试（含 `sc stop`/`sc start` 后重载再跑 ICMP）全部通过，Verifier 记录 load 2 / unload 2，无 bugcheck；随后已重置 Verifier 并重启。
- 后续回归（2026-12-22）：真实盒 os-test `real_box_virtualizes_rename_and_directory_delete_with_driver` 在 VM 通过，覆盖未映射宿主文件/目录 rename（递归 copy-up 与源墓碑）、虚拟文件及虚拟目录内 rename、目录删除（含空目录）墓碑与枚举隐藏、虚拟目录创建/非空删除失败/清空删除；`real_box_virtualizes_delete_recreate_and_replace_semantics_with_driver` 在 VM 通过，覆盖删除后重建文件/目录隐藏宿主旧内容与子项、rename replace 覆盖宿主文件、文件/目录覆盖已有目录被拒绝且失败后源/目标均保持原可见性（含失败 rename 源占位/墓碑回滚）；`real_box_virtualizes_rename_copyup_merge_semantics_with_driver` 在 VM 通过，覆盖宿主目录 rename copy-up 跳过顶层/嵌套墓碑、保留虚拟文件覆盖与重建目录并隐藏旧宿主子项、以及沙盒修改/删除重建后的文件 rename 不以宿主内容覆盖虚拟内容；`real_box_blocks_reparse_and_hardlink_escapes_with_driver` 在 VM 通过，覆盖 profile 内 junction 与虚拟存储内 junction 的写入仍落到目标路径的虚拟层（宿主目标不变、沙盒回读虚拟内容）以及硬链接创建被拒绝且宿主文件不变；`real_box_allows_profile_hardlinks_but_blocks_host_links_with_driver` 在 VM 通过，覆盖 profile 内文件间硬链接创建与共享写入，以及指向宿主或从 profile 指向宿主外路径的硬链接仍被拒绝；`real_box_restores_file_after_non_deleting_delete_open_with_driver` 在 VM 通过，覆盖仅带 `DELETE` 访问（禁止共享）打开宿主文件后不设置 disposition 直接关闭时恢复宿主内容可见性，后续真实删除仍保持墓碑与宿主不变；`real_box_keeps_host_file_visible_while_uncommitted_delete_handle_open_with_driver` 在 VM 通过，覆盖未提交 DELETE 句柄仍打开期间读取回退宿主内容；`real_box_copies_up_existing_host_file_on_open_write_with_driver`、`real_box_preserves_file_timestamps_on_rename_copyup_with_driver`、`real_box_virtualizes_ads_with_driver` 与 `real_box_virtualizes_memory_mapped_writes_with_driver` 在 VM 通过，覆盖已有宿主文件打开写入 copy-up、copy-up 保留宿主修改时间、ADS 创建/覆盖/删除的虚拟化与宿主隔离、以及内存映射写入虚拟化（宿主不变）；P3 文件虚拟化回归、helper 驱动安装/卸载与版本查询、P5 ICMP 策略回归均通过；上述 rename/目录删除（含 name provider 回调）、P3 与 ICMP 测试在开启 Driver Verifier Standard Flags 后重跑全部通过且无 bugcheck。
- Driver Verifier 复扫（2026-12-22，Standard Flags）：profile 硬链接白名单与宿主硬链接拒绝、打开写入/ADS copy-up、时间戳保留、删除打开未提交回滚与窗口期读取回退、reparse/junction 与 hardlink 边界、rename copy-up 合并（目录墓碑/虚拟覆盖/重建目录保留与文件虚拟覆盖保留）、文件边界语义、rename/目录删除、P3 文件虚拟化、P4 注册表测试矩阵（含 `KEY_FULL`/`KEY_CACHED` 合并查询、`NtQueryKey` 键名虚拟化、键 rename、安全描述符、事务 fail-closed）与 P5 ICMP（含预热与驱动卸载/重载）全部通过；期间发现并修复 `DELETE_OPENS` 静态表卸载时未释放底层 `Vec` 容量导致的 Pool Tracking `0xC4(0x62)` 泄漏，随后复扫无 bugcheck，已 `/reset` 并重启并确认无残留驱动/服务/账户/证书。
- 当前限制：硬件链接创建在文件策略下统一拒绝（沙盒内应用若依赖硬链接会失败），后续可按源/目标路径白名单细化；更长时并发与恶意路径压力矩阵仍待覆盖。
- 注册表基本/节点查询回归（2026-12-22）：VM 注册表矩阵新增 `reg_virt_basic_node_info` 与 `reg_host_basic_node_info_merged`（`NtQueryKey` class 0/1：宿主带 Class 键在虚拟覆盖句柄下返回宿主 LastWriteTime/TitleIndex/Class 与叶名，纯虚拟键返回虚拟存储元数据），测试通过并确认清理。
- 注册表其余信息类回归（2026-12-23）：VM 注册表矩阵新增 `reg_virt_extra_key_info`、`reg_host_extra_key_info` 与 `reg_host_key_flags_volatile_merged`（class 5–8 查询成功、宿主 `REG_OPTION_VOLATILE` 键在虚拟覆盖句柄下返回宿主 `KEY_FLAGS_INFORMATION` 的标志位），测试通过并确认清理。
- 注册表 hive 操作 fail-closed 回归（2026-12-23）：VM 注册表矩阵以管理员当前用户 SID 建立临时策略并启用 `SeBackupPrivilege`/`SeRestorePrivilege`，验证 `RegSaveKey`/`RegRestoreKey`/`RegLoadKey`/`RegReplaceKey`/`RegUnLoadKey` 均由驱动返回 `Access Denied`、策略移除后清理恢复；测试通过并确认清理。
- 多盒并发注册表虚拟化回归（2026-12-23）：真实盒 os-test `real_box_isolates_concurrent_multibox_registry_virtualization_with_driver` 在 VM 通过，两个盒并发各 4 线程 × 15 轮创建/写值/读写/子键创建删除与共享值操作，各盒虚拟键持久化值相互隔离、跨盒键不可见、宿主 `HKLM\SOFTWARE\IsBoxRegMultibox` 保持不存在。
- 注册表无效用户缓冲区回归（2026-12-23）：VM 注册表矩阵新增 `reg_query_key_invalid_buffer`、`reg_query_value_invalid_buffer`、`reg_query_multi_invalid_buffer`，沙盒进程以未映射用户地址调用 `NtQueryKey`/`NtQueryValueKey`/`NtQueryMultipleValueKey` 均由内核探测返回 `STATUS_ACCESS_VIOLATION`，驱动无崩溃且宿主不变；测试通过并确认清理。
- TxF 事务 fail-closed 回归（2026-12-22）：真实盒 os-test `real_box_fails_closed_transactional_file_creates_with_driver` 在 VM 通过，覆盖 `CreateFileTransactedW` 对宿主已有文件与新建路径（CREATE_ALWAYS + 写入 + Commit）均返回 `ERROR_NOT_SUPPORTED`、宿主与沙盒读视图保持原状且不产生虚拟文件。
- 目录墓碑标记冲突修复（2026-12-22）：真实盒 os-test `real_box_does_not_confuse_host_marker_name_with_directory_tombstone_with_driver` 在 VM 通过，覆盖宿主目录内名为 `.__isobox_dir_tombstone__` 的文件被虚拟删除后仅隐藏该文件、父目录其它文件读取与枚举不受影响；目录墓碑标记改为墓碑目录上的隐藏 ADS 流 `:$isobox_dir_tombstone`，rename/目录删除回归通过。
- 未提交 DELETE 窗口期写入/枚举回归（2026-12-22）：真实盒 os-test `real_box_preserves_host_content_when_writing_during_uncommitted_delete_window_with_driver` 与 `real_box_keeps_host_directory_listing_visible_during_uncommitted_delete_open_with_driver` 在 VM 通过，覆盖 DELETE 句柄未设置 disposition 时其它句柄打开写入保留宿主原内容基线（仅覆盖写入区间）、目录枚举回退宿主视图、关闭后恢复宿主可见性且宿主不变；未提交删除关闭回滚回归通过。
- 稀疏文件回归（2026-12-22）：真实盒 os-test `real_box_virtualizes_sparse_files_with_driver` 与 `real_box_preserves_sparse_host_file_content_and_attribute_on_copyup_with_driver` 在 VM 通过，覆盖沙盒内 `FSCTL_SET_SPARSE` 创建稀疏文件（逻辑大小/零洞/结尾数据/稀疏属性）落在虚拟层且宿主无文件，以及宿主稀疏文件打开写入 copy-up 保留内容、大小与稀疏属性且宿主不变；`sparse-allocated` 通过 `FSCTL_QUERY_ALLOCATED_RANGES` 验证 copy-up 后虚拟文件只分配非零区间（空洞保持未分配）。
- 跨卷 host 路径回归（2026-12-22）：VM 临时 VHD 挂载 Q: 卷后运行真实盒 os-test `real_box_virtualizes_cross_volume_host_paths_with_driver` 通过，覆盖非盒卷（Q:）宿主路径的虚拟创建/读取、宿主打开写入 copy-up、删除墓碑与枚举隐藏、目录 rename copy-up 合并及删除后虚拟条目保留、宿主目录与文件不变；同时验证盒所在卷（C:）上的同卷 rename 不发生回归；VHD 与测试目录测试后已卸载/删除。
- 多盒并发压力回归（2026-12-22）：真实盒 os-test `real_box_isolates_concurrent_multibox_virtual_writes_with_driver` 在 VM 通过，两个盒同时运行各 5 线程 × 20 轮写/读/删与共享路径写入，各盒虚拟层状态与持久化内容相互隔离、宿主目录文件保持不变。
- Oplock 回归（2026-12-22）：真实盒 os-test `real_box_virtualizes_oplock_level2_on_redirected_file_with_driver` 在 VM 通过，覆盖重定向虚拟文件句柄请求 `FSCTL_REQUEST_OPLOCK_LEVEL_2`（OVERLAPPED 异步 pending）、另一写入句柄修改触发 break 完成事件、写入落在虚拟层且宿主文件不变。
- Legacy oplock 级别回归（2026-12-23）：真实盒 os-test `real_box_virtualizes_legacy_oplock_levels_with_ack_with_driver` 在 VM 通过，覆盖虚拟文件句柄请求 `FSCTL_REQUEST_OPLOCK_LEVEL_1`/`FSCTL_REQUEST_BATCH_OPLOCK`/`FSCTL_REQUEST_FILTER_OPLOCK`（OVERLAPPED 异步 pending）、另一写入句柄触发 break、`FSCTL_OPLOCK_BREAK_ACKNOWLEDGE` 确认后触发打开完成、宿主文件不变。
- 宿主属性 copy-up 回归（2026-12-22）：真实盒 os-test `real_box_preserves_hidden_and_system_attributes_on_copyup_with_driver` 在 VM 通过，覆盖宿主 `HIDDEN|SYSTEM` 属性文件打开写入 copy-up 后虚拟层保留属性与宿主原内容基线、宿主文件属性/内容不变。
- 宿主 DACL copy-up 回归（2026-12-23）：真实盒 os-test `real_box_copies_host_dacl_on_copyup_and_grants_sandbox_access_with_driver` 在 VM 通过，覆盖宿主受限 ACL 文件打开写入 copy-up 后虚拟文件保留宿主全部 ACE 并在首部注入沙盒 SID full-control ACE（沙盒可写入）、宿主 DACL 与内容不变；copy-up/ADS/稀疏/rename 合并回归通过。
- 长路径/穿越/性能基线回归（2026-12-23）：真实盒 os-test `real_box_handles_long_paths_traversal_and_soak_with_driver` 在 VM 通过，覆盖 15 层深目录（路径长度 >400）虚拟创建/写入/读取、`..` 相对穿越路径写入仍落在虚拟层且宿主外目录不变、200 轮写/读/rename/删除 soak（约 734ms 量级）与宿主目录保持不变。
- 多盒 ICMP 并发策略回归（2026-12-23）：真实盒 os-test `network_policy_isolates_multibox_icmp_under_concurrent_updates_with_driver` 在 VM 通过，两个盒并行线程并发更新各自 ICMP 策略（deny-all / allow-all）后同时 ping `127.0.0.1`，结果为 A 阻断、B 放行且互不影响，随后交换策略再次验证。
- ICMP 非 echo 语义回归（2026-12-23）：`isobox-driver-core` 新增 `is_policy_icmp_v4/v6` 主体类型分类测试（echo/router solicitation/timestamp/information/address mask 与 ICMPv6 node information query 受策略约束，错误/应答/ND/MLD 放行），驱动 callout 使用该分类；真实盒 os-test `raw_non_echo_icmp_queries_are_denied_for_standard_sandbox_with_driver` 验证标准沙盒账户 raw ICMP timestamp 请求无论 allow-all/deny-all 均由 Windows 返回 `WSAEACCES`（10013）。
- ICMP 并发压力与第三方 WFP 共存回归（2026-12-23）：真实盒 os-test `network_policy_multibox_icmp_stress_with_firewall_coexist_with_driver` 在 VM 通过，添加 Windows Firewall 第三方出站规则（阻断 TCP 9）期间，两盒进行 6 轮并行策略更新（每轮每盒并发 3 次更新）与并发 ping，策略按盒交替阻断/放行均符合预期，规则与测试目录测试后已清理。
- 全量 Driver Verifier 复扫（2026-12-23，Standard Flags）：注册表矩阵（含 class 0–9、无效指针、特权 hive fail-closed）、ICMP 矩阵（含预热与重载）与 29 项真实盒 os-test（删除/重建/替换、rename copy-up 合并、reparse/junction 与硬链接边界、未提交 DELETE 回滚/窗口写入与目录枚举、ADS、mmap、TxF fail-closed、目录墓碑 ADS 标记、稀疏文件虚拟化/copy-up 与空洞分配、跨卷 Q: 路径与 rename、多盒文件/注册表并发隔离、oplock Level 2 与 Level 1/Batch/Filter + ack、隐藏/系统属性与 DACL copy-up、长路径/穿越/soak、非 echo ICMP/raw OS 拒绝、多盒 ICMP 策略更新压力与 Windows Firewall 共存）全部通过，Verifier 记录 load 32 / unload 32，无 bugcheck 与 crashdump；随后已 `/reset`、重启，并清理测试账号/用户目录/临时目录/测试目录/服务/驱动/证书/旧 minidump/防火墙规则/临时注册表键，复核无残留。
- 测试账号、用户目录、测试目录、服务、驱动文件、注册表测试键与测试证书均已清理；VM 保留 testsigning 开启与 Secure Boot 关闭状态以便后续驱动测试，并保留 `before-isobox-driver-test` 检查点。

## 构建

需要 WDK（含 `km\fltKernel.h` 与 `fltMgr.lib`/`wdmsec.lib`/`fwpkclnt.lib`）、MSVC 工具链与 nightly Rust（`rust-toolchain.toml` 固定 nightly）。在 WDK 10.0.28000 + MSVC 14.52 上验证编译：

```powershell
pwsh -NoProfile -File drivers/isobox-fs-rs/build.ps1
```

脚本会在 `target/wdk-compat` 自动建立 WDK 兼容根（当最新 WDK 缺少 `shared\specstrings.h` 时借用已有完整版本的 shared 头），设置 `WDKContentRoot`，调用 `cargo build --release` 并把 `isobox_fs.dll` 复制为产物：

`drivers/isobox-fs-rs/build/isobox-fs.sys`（已加入 `.gitignore`）。

纯逻辑宿主机测试（在驱动目录执行以使用 nightly 与 target 配置）：

```powershell
Push-Location drivers/isobox-fs-rs
cargo test --manifest-path ..\isobox-driver-core\Cargo.toml
Pop-Location
```

## 测试签名 VM 中的加载步骤

不要在开发主机加载未签名驱动；在开启测试签名的专用 VM 中（Gen2 需关闭 Secure Boot 才能设置 testsigning）：

```powershell
bcdedit /set testsigning on   # 管理员；需重启 VM
Copy-Item isobox-fs.sys C:\Windows\System32\drivers\isobox-fs.sys
sc.exe create isobox-fs type= filesys start= demand binPath= "\SystemRoot\System32\drivers\isobox-fs.sys"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs" /v DependOnService /t REG_MULTI_SZ /d FltMgr /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs" /v Group /t REG_SZ /d "FSFilter Activity Monitor" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances" /v DefaultInstance /t REG_SZ /d "isobox-fs Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances\isobox-fs Instance" /v Altitude /t REG_SZ /d "370000" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances\isobox-fs Instance" /v Flags /t REG_DWORD /d 0 /f
sc.exe start isobox-fs
fltmc filters                 # 应看到 isobox-fs (370000, 3 instances)
sc.exe stop isobox-fs
sc.exe delete isobox-fs
```

注意：`Instances` 下必须是名为 `DefaultInstance` 的值；缺少它时 `FltRegisterFilter` 返回 `STATUS_OBJECT_NAME_NOT_FOUND`，SCM 报错 2。驱动随主程序强制安装；正式发布前需要正式签名（WHQL/Attestation）。驱动缺失时启用 `virtualization.files` 的策略 fail-closed。

## 待完成

- P2 剩余硬化：所有权/SACL 审计保真（需 `SeRestorePrivilege`/`SeSecurityPrivilege`；DACL 已复制并注入沙盒 ACE）、更长时/大规模 fuzz 压力（基础长路径/穿越/200 轮 soak 性能基线已通过 VM 验证；reparse/junction、硬链接 profile 白名单与宿主 fail-closed、ADS、内存映射写入、打开写入 copy-up、时间戳/属性 copy-up、DACL copy-up、稀疏文件属性/内容与空洞分配保留、跨卷 host 路径与 rename、多盒并发隔离、oplock Level 2 与 Level 1/Batch/Filter + ack、TxF 事务 fail-closed 已通过 VM 验证）。
- P3 真实 box 集成：helper `ApplyVirtualizationPolicy` 已创建 `<box_dir>\virtual` 并为沙盒账户授予继承 full control；真实盒 os-test 已在 VM 通过。
- P4 注册表虚拟化扩展：完整事务提交/回滚语义（当前按设计 fail-closed 返回 `STATUS_NOT_SUPPORTED`）、更长时多用户注册表并发压力与其余 API/畸形指针矩阵（`NtQueryKey`/`NtQueryValueKey`/`NtQueryMultipleValueKey` 未映射输出缓冲已在 VM 验证由内核探测返回 `STATUS_ACCESS_VIOLATION`；`KEY_INFORMATION` class 0–9 已处理，class 9 返回系统不支持的原始状态；hive load/save/restore/replace/unload 对策略 SID 已显式 fail-closed；多盒并发虚拟键隔离已验证）。
- P5 ICMP callout 加固：入站 ICMP 过滤（Windows ICMP echo responder 属内核/System，无沙盒 SID 归属，当前不承诺；非 echo 查询类型策略主体分类、多盒并发策略更新/压力与 Windows Firewall 第三方 WFP 规则共存已通过 VM 验证，标准沙盒 raw 发送由 OS 拒绝）。
- 文件虚拟化：ACL/完整元数据保真（HIDDEN/SYSTEM 属性与时间戳已验证；ACL/所有权不复制，虚拟文件使用盒虚拟目录继承 ACL）、更长时/恶意路径压力、性能基线；正式 EV/WHQL/Attestation 签名与发布安装器待完成。

旧 C 原型保留在 `../isobox-fs/` 作为参考，待 Rust 驱动功能对齐后再决定移除。
