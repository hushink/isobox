# v3 能力规划：面向 UI 适配的库扩展清单

状态：规划中；V3-01/V3-02 盒元数据与冻结基础、V3-03 会话结束自动清理基础、V3-06/V3-07/V3-08/V3-09 运行时/进程控制/驱动状态基础、V3-11/V3-15/V3-16 快照/存储基础、自动快照边界策略与保留清理、暂停写入式在线快照基础、V3-12/V3-13 存储统计与安全回收、V3-14 文件虚拟层枚举基础、V3-21 快照归档导出/导入基础、V3-05 盒归档导出/导入基础、V3-19/V3-20 文件差异/恢复预览与恢复执行基础、V3-22/V3-23 文件/注册表规则基础、注册表值级规则基础与进程规则执行基础、V3-26 规则包导出/导入基础、V3-24 纯函数规则模拟器、V3-25 模板库基础、V3-37 能力协商/结构化错误码、V3-38 事件分类订阅过滤基础与 V3-39 C ABI v3 扩展基础、V3-27 规则审计基础与审计详情 v2、V3-28/V3-29 审计日志持久化查询与基础聚合、V3-30 审计日志过滤导出与按时间清理基础、V3-31 显式网络出站/入站/ICMP 高级规则基础、V3-32 DNS 管控与本地强制代理基础、V3-33 连接列表基础与 V3-35 Authenticode 验签基础已开始实现（见“当前实现进度”）。

本文把 `sandbox-studio.pen` 中的六个 UI 画板（隔离总览、沙箱与创建向导、沙箱详情、安全规则、拦截日志、快照与恢复）拆成库侧能力缺口，作为 v3 开发清单。设计稿只是需求来源，isobox 仍然是 **UI 无关的嵌入式库**：库负责隔离执行、安全决策、状态持久化、查询与事件；UI 负责布局、视觉、文案、本地化、图表绘制和交互流程。

## 基线：现有 v2 API

v2 已提供：

- 盒的创建、列表、查询、删除与策略持久化；
- 会话启动、根 PID、整棵进程树停止与等待；
- 显式文件/注册表映射、文件与注册表虚拟化、按盒 SID 的 TCP/UDP 粗粒度网络策略与 ICMP 出站策略；
- 手动快照创建/列表/删除/恢复、重置与 profile 内文件导出；
- 盒/快照/会话/进程/策略事件与 `PolicyWarning`；
- 驱动安装/卸载与版本握手。

v2 的关键事实需要在 v3 中先修正/扩展：

- 快照、恢复、重置与导出目前只处理 `profile` 目录，不包含文件虚拟层 `<box_dir>\virtual`；
- 盒记录只有 `id`、`display_name`、`created_at_ms`、`policy`，没有生命周期、模板、存储位置或运行态信息；
- 审计日志、规则引擎、模板库、进程指标、网络连接统计和存储池统计都不存在；
- 快照操作要求无活动会话，无法支持运行中快照或自动快照。

## 当前实现进度

- **V3-03（基础，会话结束自动清理）**：已实现可注入的每盒会话结束清理策略：
  - 新增 `CleanupPolicy`（`clear_virtual_layer`、`clear_temp_files`）、`CleanupPolicyStore` 与默认 `FileCleanupPolicyStore`（`<box_dir>/cleanup_policy.json`）；新增 `Isobox::with_cleanup_policy_store`、`box_cleanup_policy` / `set_box_cleanup_policy`，策略在 `start_session` 冻结并随会话 monitor 使用；
  - 进程树结束后，库在仍持有 BoxLock 时清理虚拟层（reparse 安全）与 `<profile>/AppData/Local/Temp` 内容；清理失败发布 `PolicyWarning`；随后注销会话、释放 BoxLock、最后发布 `SessionEnded`，修复了事件先于锁释放导致应用在事件回调中立即 reset/start 收到 `SessionActive` 的竞态；
  - 尚未实现：按年龄/大小/快照保留策略清理、非会话结束触发的清理调度以及清理结果结构化审计记录。
- **V3-06（基础）/ V3-07（基础）**：已实现 `Isobox::list_sessions()`、`Isobox::get_session()`、`Isobox::list_processes()`、`SessionHandle::session_id()` 以及 `SessionInfo` / `SessionState` / `ProcessInfo`（`crates/isobox/src/runtime.rs`）。
  - 会话注册表仅保存在当前 `Isobox` 实例内存中，进程结束/宿主退出后自动清理，**不新增持久化存储**；
  - 进程详情通过 Win32 API 尽力获取：PID/PPID、进程名、映像路径、命令行、启动时间、线程数、句柄数、累计 CPU 毫秒、工作集与私有字节；跨账户/受保护进程部分字段可能为空；
  - 尚未实现进程瞬时 CPU 百分比及逐进程状态事件（单进程终止/挂起/恢复见 V3-08，会话冻结/恢复见 V3-02）。
- **V3-08（基础）**：已实现单进程终止、挂起与恢复：
  - 新增 `Isobox::terminate_process(box_id, pid)`、`suspend_process`、`resume_process` 与 `IsoboxError::ProcessNotInSession`；调用前先验证盒存在活跃会话，且 PID 属于该会话 Job Object，否则不会下发特权操作；
  - 提权 helper 新增独立 `--control-process` 模式与 `ProcessControlRequest`（保持既有 `HelperCommand` 枚举与命令契约兼容）；helper 打开目标进程后在同一句柄上校验进程 token 用户 SID 必须等于该盒账户 SID，再执行 `TerminateProcess` / `NtSuspendProcess` / `NtResumeProcess`，避免跨盒进程或宿主进程被误操作；
  - `platform::process` 提供 `terminate_process` / `suspend_process` / `resume_process`；测试覆盖协议 JSON、活跃会话/Job 成员校验、无效 PID 与缺失账户拒绝、helper 派发、helper 二进制独立模式以及宿主机子进程挂起/恢复/终止；
  - 尚未实现逐进程挂起状态/事件与真实沙盒账户下的 OS/VM 运行验证；helper 的 SID 匹配成功路径尚未在真实盒账户上运行验证（整会话冻结/恢复见 V3-02）。
- **V3-09（基础）**：已实现驱动只读状态查询通道：
  - 驱动新增 `\Device\IsoboxStatus` / `\\.\IsoboxStatus` 只读设备（独立于仅管理员可访问的 `\\.\IsoboxControl`），SDDL 仅授予 SYSTEM/Administrators 完全访问和交互用户 `GR`（通用读）；该设备只允许只读状态查询与带令牌认证的审计查询（见 V3-27），其他 IOCTL 一律 `STATUS_ACCESS_DENIED`，不会暴露写控制面；
  - 新 IOCTL `0x00226014` 返回 12 字节：协议版本、ICMP 协议版本、能力位（当前值 255：bit0 状态查询、bit1 审计查询、bit2 文件规则、bit3 注册表规则、bit4 进程规则、bit5 注册表值级规则、bit6 ICMP 规则、bit7 审计详情查询）；宿主 `DriverStatus::supports(capability)` 可按位探测；
  - 新增 `DriverStatus`（serde 可序列化）、`decode_driver_status`、`DriverStatus::compatible`、`query_driver_status`、`Isobox::driver_status()`，非提权宿主无需 UAC 即可查询驱动是否连接及协议/能力；
  - 尚未实现驱动断开/重载事件推送、询问能力位；2026-12-23 已在 Hyper-V Win10 19044 + Driver Verifier VM 通过能力位 `0xFF` 与真实盒内核能力验证（见 `docs/v3-kernel-special-review.md`）；状态查询不包含敏感盒路径或策略内容。
- **V3-01 / V3-02（基础）**：已实现盒元数据、归档状态与对应持久化抽象：
  - 新增 `BoxMetadata`（`archived`、`archived_at_ms`、`template_id`、`template_version`）、`BoxMetaStore`、`MetadataStoreError`（现有 `SnapshotMetaError` 的别名）与默认 `FileBoxMetaStore`；
  - 新增 `IsoboxStores` 与 `Isobox::with_stores(...)`，应用可同时注入自己的快照元数据存储和盒元数据存储；`FileBoxMetaStore` 默认写入盒目录 `box-meta.json`；
  - 新增 `Isobox::box_metadata`、`set_box_metadata`、`archive_box`、`unarchive_box`、`list_box_summaries`、`BoxState`、`BoxSummary` 与 `EventKind::BoxMetadataChanged`；
  - 归档需要无活动会话；归档盒 `start_session` 返回 `BoxArchived`；删除盒同步清理元数据存储；
  - 新增 `Isobox::freeze_box` / `unfreeze_box`：要求活跃会话，循环读取会话 Job Object 的当前 PID 集合，通过 helper 独立 `--control-processes` 模式与 `ProcessListControlRequest` 一次提权调用批量挂起/恢复；helper 对每个 PID 在操作句柄上校验账户 SID，跳过已退出 PID，挂起失败时回滚已挂起进程；成功后更新 `SessionState::Frozen` / `BoxState::Frozen`，冻结期间拒绝逐进程 `suspend_process`/`resume_process`（`SessionFrozen`）但允许终止进程，冻结状态仅保存在会话注册表内存中，随会话结束清理；逐进程原有挂起计数不会保留；
  - 尚未实现模板库规则继承与自动应用、与在线快照一致的驱动冻结/落盘机制；`freeze_box`/`unfreeze_box` 的成功 SID 路径尚未在真实盒账户/VM 验证。
- **V3-11（基础）/ V3-15（基础）/ V3-16（基础）**：已实现虚拟层路径访问器、快照覆盖虚拟层与快照元数据抽象存储：
  - `Layout::virtual_dir()`、`Layout::snapshot_virtual_dir()`；`snapshot::export` 保持 profile 兼容，新增 `ExportArea::{Profile, Virtual}` 与 `export_area`；
  - 快照内容 = profile 目录 + 伴生 `<name>.virtual` 目录（虚拟文件层）；恢复原子交换两者，重置同时清空 profile 与虚拟层；旧快照（无 `.virtual`）恢复时移除当前虚拟层；
  - 新增 `SnapshotInfo` / `SnapshotKind` / `SnapshotMetaStore`：**应用可通过 `Isobox::with_snapshot_store(...)` 注入自己的持久化实现**；默认 `FileSnapshotMetaStore` 写入盒目录 `snapshot-meta.json`，`Isobox::list_snapshot_info()` 返回时间、类型、大小和文件数；
  - 尚未实现运行中在线快照（快照归档导出/导入基础见 V3-21）；其它持久化能力（审计日志、盒状态/模板）后续应沿用同样的应用可注入存储抽象。
- **V3-15 / V3-16（基础）/ V3-17（离线自动）/ V3-18（基础，保留策略）**：已实现每盒自动快照边界策略与自动快照保留清理：
  - 新增 `SnapshotPolicy`（`snapshot_on_session_start`、`snapshot_on_session_end`、`auto_snapshot_interval_secs`、`max_auto_snapshots`、`max_auto_bytes`）、`SnapshotPolicyError`、`SnapshotPolicyStore` 与默认 `FileSnapshotPolicyStore`（`<box_dir>/snapshot_policy.json`）；`Isobox::with_snapshot_policy_store` 可注入应用存储，`box_snapshot_policy` / `set_box_snapshot_policy` 读写并校验（间隔/上限必须 >= 1，拒绝未知 JSON 字段）；删除盒同步清理策略；
  - 会话启动在持锁且凭据/策略校验通过后、进程创建前，可按 `snapshot_on_session_start` 捕获 `kind=auto` 的 `auto-<unix_ms>[-n]` 快照；会话结束在清理之后、释放 BoxLock 之前按 `snapshot_on_session_end` 捕获 auto 快照，失败发布 `PolicyWarning` 而不阻止会话收尾；`run_snapshot_policy` 在距最新 auto 快照达到间隔时捕获 auto 快照：无活动会话时走独占锁离线快照，本实例存在活动会话时自动使用暂停写入式在线快照并记录为 `Auto`，随后应用保留清理（宿主关闭期间不运行后台线程，由宿主定时调用 `run_snapshot_policy`，重启后按持久化元数据判断是否到期）；
  - `apply_snapshot_retention` 仅清理 `kind=auto` 的快照，按最旧优先删除至满足数量和总字节上限（`RetentionOutcome { deleted, freed_bytes }`），保留至少最新一个 auto 快照，人工与 `pre-restore` 快照永不被自动删除；删除会发布 `SnapshotDeleted`；
  - **在线快照（暂停写入方案）**：新增 `Isobox::create_snapshot_online(id, name)`：要求存在本实例注册的活动会话，通过 `session_control` 与内部 `online_guard` 串行化并阻止会话 monitor 在快照期间注销/释放 BoxLock；会话运行时调用 helper `control_processes` 批量挂起整棵进程树、在全部进程暂停期间复制 profile 与虚拟层、完成后恢复所有进程并恢复 `Running` 状态；若会话原本已 `Frozen` 则保持冻结且不额外挂起；恢复失败发布 `PolicyWarning` 并返回错误；快照记录为 `Manual` 并发布 `SnapshotCreated`；名称已存在时不挂起进程直接返回 `AlreadyExists`；
  - 尚未实现：VSS 卷影副本/驱动级冻结落盘（当前依赖进程挂起，未提交的内核 I/O/文件缓存与注册表 hive 落盘不在事务内）、后台定时线程与宿主关闭期间自动运行、快照合并/压缩、在线恢复以及真实 VM 运行验证；`create_snapshot_online` 的 helper 挂起/恢复成功路径仅在合成 Job 会话下测试，需真实盒账户/VM 验证。
- **V3-12 / V3-13（基础，存储统计与回收）**：已实现 reparse-safe 的存储用量统计与安全回收：
  - 新增 `BoxStorageInfo`（`box_id`、`profile_bytes`、`virtual_bytes`、`snapshot_bytes`、`temp_bytes`、`reclaimable_bytes`、`total_bytes`）、`StorageReport`（`root`、每盒统计、`total_bytes`、`volume_free_bytes`）、`StorageError` 与 serde JSON 契约；`Isobox::box_storage_report(id)` / `storage_report()` 遍历时不跟随 junction/symlink（reparse point 跳过），临时层统计 `<profile>/AppData/Local/Temp`，`reclaimable_bytes = temp + virtual`，卷剩余空间通过 `GetDiskFreeSpaceExW` 尽力获取；
  - 新增 `ReclaimOptions`（`clear_temp_files`、`clear_virtual_layer`、`apply_snapshot_retention`）与 `ReclaimOutcome`（`freed_bytes`、清理标志、`deleted_snapshots`）；`Isobox::reclaim_space(id, options)` 在独占 BoxLock 下执行（活动会话返回 `SessionActive`），复用 reparse 安全的 temp/virtual 清理与自动快照保留策略，按前后 `total_bytes` 差值报告释放空间并发布快照删除事件；
  - 尚未实现：配额限制与容量阈值事件、按年龄/大小的清理调度、路径分类配置（缓存/下载/临时分类明细）、`estimate_box_footprint`、快照合并/压缩以及跨卷/多存储池根配置（V3-04）。
- **V3-14（基础，文件虚拟层枚举）**：已实现文件虚拟层与墓碑记录的 reparse-safe 枚举：
  - 新增 `VirtualLayerRecord`（`host_path` 逻辑宿主 DOS 路径、`virtual_path` 虚拟层存储路径、`change` 复用 `DiffChange::{Added,Modified,Removed}`、`is_tombstone`、`size_bytes`）、`VirtualLayerQuery`（`change`、`path_contains`、`is_tombstone`、`offset`、`limit` 0 默认 500 / 最大 5000）、`VirtualLayerPage`（`entries`、`total`、`offset`、`has_more`）与 `VirtualLayerError`；`Isobox::virtual_layer(id, query)` 要求盒存在，虚拟层不存在时返回空页；
  - 枚举 `<box_dir>/virtual/<Drive>/...` 普通文件并按宿主目标是否存在区分 `added` 与 `modified`，枚举 `<box_dir>/virtual/.tombstones/...` 文件为 `removed` 墓碑项（跳过 reparse point、ADS/标记名与无效盘符路径）；结果按宿主路径大小写不敏感稳定排序并支持过滤/分页；
  - 尚未实现：虚拟目录项枚举与目录墓碑、注册表虚拟键值计数/枚举摘要（依赖加载沙盒用户 hive）、来源层标注、按大小/类型分类过滤以及 UI 差异层分页联动。
- **V3-21（基础，快照归档导出/导入）**：已实现带版本号清单的单文件快照归档：
  - 归档格式 `ISOBXSNP` magic + `version=1` + 清单长度 + JSON 清单（`snapshot_name`、`snapshot_kind`、`created_at_ms`、每条 `layer`/`path`/`size_bytes`）+ 顺序文件数据；新增 `SnapshotArchiveInfo`、`SNAPSHOT_ARCHIVE_VERSION` 与 `SnapshotError::InvalidArchive`；
  - `Isobox::export_snapshot_archive(id, name, dest)` 读取快照 profile 与虚拟层文件，拒绝 reparse point 与非法相对路径，按层/路径稳定排序后写入临时文件并原子重命名；保留快照 `kind`/`created_at_ms` 与元数据时间；目标已存在返回 `AlreadyExists`；
  - `Isobox::import_snapshot_archive(id, archive, name)` 在独占 BoxLock 下解析并校验 magic/版本/清单长度/条目上限/总文件长度、拒绝 `..`、绝对路径、反斜杠、冒号、控制字符、Windows 非法字符、尾随点/空格与大小写不敏感重复路径；校验通过后先解压到暂存目录，再重命名到目标快照（失败回滚），恢复清单中的 `kind`/`created_at_ms`，写入注入的快照元数据存储并发布 `SnapshotCreated`；删除盒仍清理快照；
  - 尚未实现：归档压缩/加密、数字签名与完整性哈希、跨版本迁移/分卷、归档内盒 ID/策略校验、盒级归档（已实现基础见 V3-05）以及真实快照恢复联动运行验证。
- **V3-05（基础，盒归档导出/导入）**：已实现跨盒迁移配置、规则与文件的单文件盒归档：
  - 新增 `BOX_ARCHIVE_VERSION=1`、`BoxArchiveInfo`、`BoxArchiveError`；归档使用 `ISOBXBOX` magic + 版本 + 清单长度 + JSON 清单 + 顺序文件数据，清单包含 display name、原创建时间、完整 `Policy`、`BoxMetadata`、文件/注册表/进程/入站/注册表值级/ICMP 规则、网络规则、DNS/代理/清理/快照策略以及 profile/虚拟层条目；
  - `Isobox::export_box_archive(id, dest)` 在独占 BoxLock 下读取所有注入存储与存储路径，收集 profile 与虚拟层文件（拒绝 reparse point、非 UTF-8/非法路径），按层/路径排序写入临时文件并原子重命名；不包含账户 DPAPI 凭据、ACL 授权、审计令牌、grants 或快照；
  - `Isobox::import_box_archive(archive, display_name)` 先完整校验归档头/版本/清单/路径安全/重复路径/总长度与各配置合法性（策略、规则 expanded、网络/DNS/代理/快照策略校验），再通过 `create_box` 生成新 BoxId、新随机密码与账户配置，解压 profile/虚拟层到新盒目录并写回所有注入存储；任一步失败时尽力调用 `delete_box` 回滚；支持覆盖显示名，凭据永不复用原盒；
  - 尚未实现：归档压缩/加密/签名与完整性校验、归档内模板内容或账户/ACL 迁移、原 BoxId/原创建时间恢复、快照一并导出（使用 V3-21）、跨版本迁移、导入时目标存储部分成功后的强事务回滚以及真实账户/ACL/VM 下导入启动验证。
  - 新增 `DiffLayer`（`profile`/`virtual`）、`DiffChange`（`added`/`modified`/`removed`）、`DiffEntry`、`DiffSummary`、`SnapshotDiff`、`RestorePlan`；
  - 新增 `snapshot::diff_snapshot_to_current`、`snapshot::diff_snapshots`、`snapshot::plan_restore` 及 `Isobox::diff_snapshot_to_current`、`diff_snapshots`、`preview_restore`；
  - 文件差异按内容（流式字节比较）和大小识别新增/修改/删除，覆盖 profile 与虚拟层；恢复计划以 `current -> snapshot` 方向给出待恢复/删除文件、计数、字节与预计释放空间；
  - 当前仅覆盖文件层，注册表 hive 的结构化键值差异、差异分页/过滤与真正在线一致恢复尚未实现；恢复执行选项见下一项，实际回滚仍使用现有 `restore_snapshot`。
- **V3-17（基础，暂停写入式在线快照）**：已实现 `Isobox::create_snapshot_online(id, name)`，通过串行化守卫临时挂起活动会话进程树并在持锁保护下复制 profile/虚拟层（详见上条），尚未实现 VSS/驱动级冻结落盘与在线恢复。
- **V3-20（基础，恢复执行与活动会话处理）**：已实现 `RestoreOptions` / `RestoreOutcome` 与 `Isobox::restore_snapshot_with_plan`：
  - `preserve_current_snapshot` 在恢复前自动创建 `pre-restore-<unix_ms>[-n]` 快照，并在 `SnapshotInfo.kind` 标记为 `pre-restore`，发布 `SnapshotCreated`/`BoxRestored` 事件；目标快照不存在时先返回 `Snapshot(NotFound)`，不会创建无用的 pre-restore 快照；
  - `terminate_active_session` 开启时，如果本 `Isobox` 实例注册了该盒的活动会话，通过其 Job Object 终止整棵进程树、等待活动进程归零与 BoxLock 释放，再执行 profile+virtual 原子交换；未开启时返回 `SessionActive`；由外部进程/未知持有者持有的锁仍返回 `SessionActive`（不跨进程终止）；返回 `RestoreOutcome { restored_snapshot, pre_restore_snapshot, terminated_session_id }`；
  - 尚未实现：恢复前冻结而不是终止、恢复进度与取消（V3-10）、VSS/在线一致性、恢复前自动快照命名/保留策略联动以及恢复时终止后的规则/策略回滚（盒策略与规则存储仍保留当前配置）；`restore_snapshot` 原有行为保持兼容。
- **V3-22（基础）/ V3-23（文件/注册表规则基础）**：已实现有序文件与注册表规则模型、应用可注入存储、wire 协议与驱动执行：
  - 新增 `RuleSet` / `FileRule` / `RuleAction`（`block`/`isolate`/`allow`）/ `RuleAccess`（`read`/`write`/`delete`/`any`）与 JSON schema（`rules.rs`）；规则按声明顺序匹配，支持进程名 glob 与大小写不敏感路径 glob（`*` 不跨目录、`**` 跨目录）；
  - 新增 `RuleStore` 抽象、默认 `FileRuleStore`（`<box_dir>/rules.json`）以及 `Isobox::with_rule_store(...)`、`box_rules` / `set_box_rules`；应用可注入自己的持久存储；规则保存前展开 `%ENV%`、规范化路径并校验绝对 `<drive>:\` 路径与进程名；
  - 规则要求盒策略启用 `virtualization.files = true` 且 `strategy = virtualize`，否则 `start_session` 返回 `IsoboxError::Rules(RuleError::UnsupportedPolicy)`。会话启动前将规则物化到盒目录缓存供提权 helper 读取，helper 在应用虚拟化策略后通过新 IOCTL `0x0022A018` 下发；驱动维护按盒的编译规则表并在 `REMOVE_BOX`/卸载时清理；
  - 内核在 pre-create 阶段对目标路径与进程映像名评估规则：`block` 拒绝访问，`isolate` 在盒目录/profile 外强制文件写入/删除进入虚拟层，`allow` 在盒目录/profile 外放行直接写宿主；盒目录内部与系统关键路径保护优先；文件重命名目标路径与硬链接目标路径也按写访问评估规则（`block` 拒绝并审计，`isolate` 强制虚拟目标，`allow` 记录审计），避免通过重命名/硬链接绕过 pre-create 规则；
  - 新增注册表规则：`RegistryRuleSet` / `RegistryRule`（复用 `RuleAction`/`RuleAccess`），路径根别名规范化为 `HKLM`/`HKCU`/`HKU`（`HKCR` 展开为 `HKLM\Software\Classes`），拒绝控制字符、空段与 `.`/`..`；`RuleStore` 增加默认 `get_registry`/`put_registry`（旧文件存储默认无注册表规则，`put_registry` 明确报错），`FileRuleStore` 持久化 `<box_dir>/registry_rules.json`；新增 `Isobox::box_registry_rules` / `set_box_registry_rules`，会话启动要求同样 `files=true` + `virtualize`，物化 `registry_rules.json` 缓存并通过新 IOCTL `0x0022A024` 下发；驱动维护独立 `REG_RULES` 表并在 `REMOVE_BOX`/卸载清理；
  - 驱动在注册表 key pre-create/open 阶段按顺序评估 `block`/`isolate`/`allow`：`block` 返回 `STATUS_ACCESS_DENIED`，`isolate` 对 HKLM/HKCR 写入/删除强制进入虚拟注册表，`allow` 对匹配键强制 Host 直通；HKCU 自有 hive 与根键/系统关键路由保护优先；注册表规则命中同样写入 V3-27 审计 ring（path 为规范化注册表路径）；
  - 规则 ID/作用域/模板来源与规则包仅部分（规则包见 V3-26、模拟器见 V3-24）；尚未实现 `ask` 动作、剪贴板规则类别与完整 VM 运行时验证（文件/注册表规则命中审计见 V3-27 基础，进程创建规则见 V3-23 进程规则执行，注册表值级规则见下）。
- **V3-23（基础，注册表值级规则）**：已实现按盒注册表值级规则模型、存储、协议与驱动执行：
  - 新增 `RegistryValueRuleSet` / `RegistryValueRule`（复用 `RuleAction`/`RuleAccess`，`path` 规范化根别名，`value` 为大小写不敏感值名 glob，可选 `process`）；最多 1024 条，拒绝控制字符、分隔符、冒号、空值与 `.`/`..`；`value` 为 `(Default)`（大小写不敏感）时规范化为 `(Default)` 并专门匹配注册表默认值（空值名），审计路径显示为 `key\(Default)`；`RuleStore` 增加默认 `get_registry_values`/`put_registry_values`，`FileRuleStore` 持久化 `<box_dir>/registry_value_rules.json`；新增 `Isobox::box_registry_value_rules` / `set_box_registry_value_rules`，会话启动要求文件虚拟化并物化缓存；
  - helper 在 `ApplyVirtualizationPolicy` 中读取物化规则并通过新 IOCTL `0x0022A02C` 下发；驱动维护 `REG_VALUE_RULES` 表，在注册表回调的 query/set/delete/query-multiple value 阶段按 `key\value`、进程名、访问掩码顺序评估：`block` 返回 `STATUS_ACCESS_DENIED`，`isolate` 在读取时禁止宿主回退并维持虚拟写入/删除，`allow` 保持正常虚拟化语义；规则命中写入 V3-27 审计 ring（path 为 `key\value`，access 为 `read`/`write`/`delete`，`rule_index` 为规则索引）；枚举值阶段按 read/any 规则过滤：`block` 隐藏该值，`isolate` 隐藏仅来自宿主的值、保留虚拟层值，`allow` 不隐藏；直接查询仍由 query 回调拦截；`REMOVE_BOX` 与卸载清理规则表；
  - 尚未实现：自有 hive 句柄上的值规则、完整 VM 下默认值/枚举隐藏/值规则运行验证（2026-12-23 已在 Hyper-V Win10 19044 + Driver Verifier VM 通过真实盒测试，宿主直通键通过 post-open 上下文支持值规则）；进程名沿用驱动短映像名匹配。
- **V3-23（基础，进程规则执行）**：已实现按盒进程创建阻断/允许规则：
  - 新增 `ProcessRuleSet` / `ProcessRule` / `ProcessRuleAction`（`block`/`allow`）与 serde JSON 契约；规则按声明顺序匹配，`image` 为可执行文件名大小写不敏感 glob（`*`/`?`），最多 1024 条，拒绝路径分隔符、冒号、控制字符与空名称；`RuleStore` 增加默认 `get_process`/`put_process`（兼容现有存储），`FileRuleStore` 持久化 `<box_dir>/process_rules.json`，新增 `Isobox::box_process_rules` / `set_box_process_rules`；
  - 会话启动要求 `virtualization.files = true` + `virtualize`，物化 `process_rules.json`；helper 在 `ApplyVirtualizationPolicy` 中通过新 IOCTL `0x0022A028` 下发（wire 携带 box_id、SID 与规则）；驱动维护按 SID 的进程规则表，在 `PsSetCreateProcessNotifyRoutineEx` 创建回调中提取映像名并顺序评估：`block` 设置 `CreationStatus = STATUS_ACCESS_DENIED` 阻止创建，`allow` 放行并停止匹配，无命中默认放行；配置了规则但映像名不可获取时 fail-closed 拒绝；规则命中（允许或阻断）写入 V3-27 审计 ring（`access=any`、`rule_index` 为规则索引、`path` 为映像路径、`process` 为映像名）；`REMOVE_BOX` 与驱动卸载清理规则表；
  - 尚未实现：按完整映像路径/父进程/签名匹配、剪贴板规则；真实盒账户/VM 下阻断与放行子进程创建及审计已于 2026-12-23 在 Hyper-V Win10 19044 + Driver Verifier VM 通过；当前规则仅作用于开启文件虚拟化并成功下发驱动策略的会话。
- **V3-26（基础，规则包导出/导入）**：已实现跨盒带版本号的 JSON 规则包：
  - 新增 `RulePack`（`version`、`name`、`exported_at_ms` 及文件/注册表/进程/入站/注册表值级/ICMP/网络七类规则集，`deny_unknown_fields`）、`RULE_PACK_VERSION=1`、`RulePackImportMode::{Replace,Merge}`、`RulePackInfo`、`RulePackImportOutcome` 与 `RulePackError`；`RulePack::validate_and_expand()` 校验版本并规范化/验证全部规则集（规则数上限、路径/值/域名校验等）；
  - `Isobox::export_rule_pack(id, dest)` 读取存储中的全部规则并校验后写入临时文件原子重命名（目标已存在报错）；`Isobox::import_rule_pack(id, source, mode)` 限制 8 MiB、先完整校验再写回所有注入存储；`Replace` 全量替换；`Merge` 在现有规则后追加（现有规则优先），网络规则模式为任一 AllowList 即 AllowList，并在合并后重新校验上限；返回导入与合并后规则总数；
  - 尚未实现：TOML 规则包、跨版本迁移器、规则包签名/来源校验、按类别/作用域部分导入、模板引用与未保存草稿的规则包，以及导入失败时跨存储强事务回滚（当前写入前已全部校验，但多存储写入中途失败可能部分生效）。
- **V3-25（基础，模板库与继承/覆盖）**：已实现可注入存储的 UI 无关盒模板与继承：
  - 新增 `BoxTemplate`（`id`、`version`、`policy`、`rules: RulePack`、可选 `estimated_footprint_bytes`、不透明 `extensions` 字符串映射）、`TemplateError::{InvalidTemplate,NotFound,NotAssigned,Io,Json}`、`TemplateStore` 抽象与默认 `FileTemplateStore`（`<root>/templates/<id>.json`）；`BoxTemplate::validate_and_expand` 校验模板 ID（`[A-Za-z0-9_-]{1,64}`）、版本、可选估算字节、策略与规则包；`Isobox::with_template_store(...)` 可注入应用后端；
  - 新增 `list_templates` / `get_template` / `save_template` / `delete_template`、`create_box_from_template(display_name, template_id)`（新建盒并应用模板策略/规则，写入 `BoxMetadata.template_id/template_version`，失败回滚删除新盒）、`apply_template_to_box(box_id, template_id)`（更新策略、全部规则集与模板元数据并发布事件）、`reset_box_to_template(box_id)`（按 `BoxMetadata.template_id` 读取当前模板重置策略与规则并刷新版本；未分配返回 `NotAssigned`）；
  - 尚未实现：模板规则继承/盒级覆盖差异存储（当前应用模板会整体替换规则与策略）、模板版本历史/迁移、模板导入导出包、模板引用计数/删除保护、内置模板数据与 UI 文案（按要求由 UI 层负责）以及应用模板时跨存储强事务回滚。
- **V3-24（基础，纯函数规则模拟器）**：已实现无副作用规则模拟与草稿验证：
  - 新增 `SimulationRequest`（`file`/`registry`/`registry-value`/`process`/`network`/`inbound`/`icmp` 标签枚举）、`SimulationDecision { action, category, matched_rule_index, matched_rule_id, reason }`、`SimulationAction::{Allow,Block,Isolate,Unmatched}`、`SimulationCategory`、`SimulationError` 与 `simulate_rules(&RulePack, &SimulationRequest)`；`Isobox::simulate_rules(id, request)` 读取该盒当前持久化规则并模拟，未修改任何状态；
  - 匹配语义与内核/宿主规则保持一致：文件/注册表/注册表值级规则按 `enabled`、访问掩码、进程 glob、路径 glob 与值名 `(Default)`/glob 顺序匹配并返回规则索引及文件/注册表稳定 `rule_id`；进程规则按短映像名 glob；网络规则按协议/端口/CIDR/精确域名匹配，`AllowList` 模式无命中返回默认阻断、`Extend` 返回未命中；入站规则按协议/本地端口闭区间/远端 CIDR；ICMP 规则按类型/码/远端 CIDR；草稿包会先执行与导入相同的 `validate_and_expand()` 校验；
  - 尚未实现：基础 `NetworkPolicy`/`InboundPolicy`/基础 ICMP 策略与资源限制的完整组合模拟（当前只模拟规则包本身，未命中返回 `Unmatched` 由调用方解释默认策略）、域名解析后 IP 集合匹配、规则优先级冲突解释/可视化、剪贴板/`ask`/签名条件模拟以及多规则同时命中的候选列表。
- **V3-39（基础，C ABI v3 扩展）**：已扩展 C ABI 与 `crates/isobox/include/isobox.h` 覆盖核心 v3 查询/控制面：
  - JSON 查询：`isobox_capabilities_json`、`isobox_box_summaries_json`、`isobox_box_metadata_json`、`isobox_set_box_metadata_json`、`isobox_box_storage_report_json`、`isobox_storage_report_json`、`isobox_virtual_layer_json`、`isobox_list_snapshot_info_json`、`isobox_list_sessions_json`、`isobox_list_processes_json`、`isobox_list_connections_json`、`isobox_query_audit_log_json`、`isobox_sync_audit_json`、`isobox_simulate_rules_json`、`isobox_list_templates_json`、`isobox_get_template_json`；
  - 控制：`isobox_export_audit_log`、`isobox_export_rule_pack`/`isobox_import_rule_pack`、`isobox_export_box_archive`/`isobox_import_box_archive`、`isobox_create_snapshot_online`、`isobox_export_snapshot_archive`/`isobox_import_snapshot_archive`、`isobox_save_template_json`/`isobox_delete_template`/`isobox_apply_template_to_box`/`isobox_reset_box_to_template`/`isobox_create_box_from_template`；沿用 UTF-8 + 堆分配字符串 + `isobox_string_free` 与 `ISOBOX_OK/ERROR` 约定；
  - 尚未实现：全部 v3 结构的独立 C getter/setter（规则集/策略目前通过规则包/JSON 文件或 Rust API）、C 侧结构化错误码/错误详情（当前错误字符串仍为 Display 文本）、C ABI 事件分类过滤订阅、长任务进度/取消 C API 以及 `isobox.h` 自动生成/ABI 版本化校验。
- **V3-38（基础，事件分类与订阅过滤）**：已实现事件分类与按类别订阅：
  - 新增 `EventCategory::{Lifecycle,Snapshot,Session,Process,Policy}` 与 `EventKind::category()` 稳定映射（盒创建/删除/元数据变更→lifecycle；快照创建/删除/恢复→snapshot；会话开始/结束→session；进程创建/退出→process；策略变更/告警→policy）；
  - `EventHub::subscribe_categories(&[EventCategory])` 与 `Isobox::subscribe_categories(...)` 按位掩码过滤订阅，保留原有 `subscribe()`（接收全部事件）与 `std::sync::mpsc` 兼容；空类别列表不接收事件；断开订阅自动清理；
  - 尚未实现：各列表查询接口统一过滤器/排序键/游标/总量约定（目前各自独立查询模型）、事件分类中的审计/权限请求/操作进度/驱动状态类别（相关事件源尚未实现）、事件重放/持久化与跨进程订阅通道。
- **V3-37（基础，能力协商与结构化错误码）**：已实现库/helper/驱动协议能力报告与稳定错误码：
  - 新增 `Capabilities`（`library_version`、`helper_protocol`、`driver_protocol`、`icmp_protocol`、`driver: Option<DriverStatus>`、`driver_error`、`features`）与 `LIBRARY_FEATURES` 特性名列表；`Isobox::capabilities()` 查询驱动状态但不因驱动不可用而失败（驱动不可用时 `driver=None`、`driver_error` 给出原因），`Capabilities::compatible_with_driver(status)` 输出协议兼容性；
  - 新增 `ErrorDetail { code, message }` 与 `IsoboxError::error_code()` / `IsoboxError::detail()`：覆盖盒/快照/归档/锁/helper/映射/各规则/模拟/模板/代理/签名/审计/会话/平台等稳定 machine-readable 错误码（如 `box.not_found`、`session.invalid_start`、`template.not_assigned`、`audit.not_configured`），供 UI 本地化与结构化展示；`Capabilities`/`ErrorDetail` 均实现 serde JSON 契约；
  - 尚未实现：所有公共模型的统一 schema 版本号/JSON Schema 导出、错误 details 的字段级扩展（例如具体参数名/规则索引）、helper 真实协议版本协商错误码细分、驱动能力位与各功能 API 的强制 fail-closed 联动校验（当前由调用方按 `driver.supports(...)` 判断）以及 C ABI 侧能力/错误码映射（V3-39）。
- **V3-27（基础，规则与默认决策审计）**：已实现内核文件/注册表规则命中及默认隔离/拒绝决策审计与令牌认证只读查询通道：
  - 驱动在文件 pre-create 与注册表 key pre-create/open 阶段对实际生效的 `block`/`allow`/`isolate` 规则命中生成 `AuditRecord`（`seq`、时间戳、PID、进程映像名、目标 DOS/注册表路径、访问类型、结果、规则索引），按盒维护有界 256 条 ring 与 `dropped` 计数；规则索引对应保存的完整规则集顺序（含 disabled 规则）；
  - 未命中规则时也记录默认隔离/拒绝决策（`rule_index = None`）：文件路由 `VirtualWrite`/`VirtualDelete` 记为 `isolated`，`DenyReadOnly`/`DenyBoxInternal`/`DenySystemCritical`/`DenyUnmapped`/`Invalid` 记为 `blocked`；注册表路由 `VirtualWrite`/`VirtualDelete` 记为 `isolated`，`DenyReadOnly`/`DenySystem`/`DenyUnmapped`/`Invalid` 记为 `blocked`；普通读取/枚举/Host/OwnHive 不记录；只有已配置审计令牌的盒才产生记录；
  - 新增管理 IOCTL `0x0022A020`（`SET_BOX_AUDIT`）：helper 应用虚拟化策略时读取 `<box_dir>/audit.token`（`start_session` 每次生成的 32 字节随机令牌），配置令牌并清空旧 ring；无令牌时清除该盒审计配置；`REMOVE_BOX` 与驱动卸载同步清理；
  - 只读状态设备新增 IOCTL `0x0022601C`（`QUERY_AUDIT`）：调用方提交 `box_id`、32 字节令牌、`after_seq` 与 `max_records`（1..=256）；驱动常量时间比较令牌后返回最多 `max_records` 条记录，响应包含 `dropped`、`next_seq`、`has_more`；无效令牌/未知盒返回 `STATUS_ACCESS_DENIED`；
  - 新增 `AuditResult`、`AuditRecord`、`AuditBatch`、`AuditError`、`Isobox::query_audit(box_id, after_seq)`（默认每次请求 128 条，调用方按 `next_seq` 续查），以及 `encode_box_audit`、`encode_audit_query`、`decode_audit_batch`、`query_box_audit`、`DRIVER_AUDIT_PROTOCOL_VERSION=1` 与 `DRIVER_CAPABILITY_AUDIT_QUERY=2` 能力位；解码将 FILETIME ticks 转为 Unix ms，驱动单条记录截断为进程名最多 64 字符、路径最多 512 字符；
  - 驱动进程创建规则命中、文件重命名/硬链接目标规则命中同样写入该审计 ring；`access=any`（线协议值 7）在宿主解码为 `RuleAccess::Any`；
  - **审计详情 v2**：新增管理/只读协议 IOCTL `0x00226034`（`QUERY_AUDIT_DETAILS`，协议版本 2），在同一 ring 上返回扩展字段：`redirect`（隔离文件写入/删除/重命名被重定向到的虚拟层 DOS 路径）与 `rule_id`（文件/注册表规则内容的稳定 FNV-1a 64 位哈希，排除 `enabled` 与规则顺序、ASCII 大小写不敏感；`FileRule::rule_id`、`RuleSet::rule_ids`、`RegistryRule::rule_id`、`RegistryRuleSet::rule_ids` 与驱动一致计算）；宿主新增 `AuditDetailRecord` / `AuditDetailBatch`、`encode_audit_detail_query`、`decode_audit_detail_batch`、`query_box_audit_details`、`DriverClient::query_audit_details` 与 `Isobox::query_audit_details`；
  - 尚未实现：网络决策审计、精确字节数统计、注册表/进程/值级规则的稳定 ID、事件推送/后台实时通道、审计持久化/过滤查询/时间线/导出与测试签名 VM 运行验证；当前 ring 容量 256，溢出丢弃计数，令牌文件位于盒目录（依赖盒目录 ACL 不被沙盒账户/其他用户读取）。
- **V3-28（基础）/ V3-29（基础，审计持久化、查询与聚合）**：已实现可注入持久化审计日志、驱动增量同步与基础聚合：
  - 新增 `AuditLogRecord`（包含 `box_id`、`seq`、时间、进程、目标路径、访问/结果、规则索引/稳定 ID、重定向路径）、`AuditLogPage`、`AuditLogQuery`（`after_seq`、时间范围、结果、访问、进程大小写不敏感精确匹配、路径子串、`rule_id`、limit 0 默认 100 / 最大 1000）、`AuditSummary`、`AuditTimelineBucket`、`AuditSyncOutcome` 与 `AuditLogError`；`AuditLogStore` 为应用可注入持久化接口（`append`/`query`/`last_seq`/`set_last_seq`/`remove_box`），默认 `FileAuditLogStore` 写入 `<box_dir>/audit_log.jsonl` 与 `<box_dir>/audit_log.cursor`；
  - `Isobox::with_audit_log_store(...)` 注入存储、`with_driver_client(...)` 注入驱动客户端；`sync_audit(id)` 读取审计令牌后按游标分页拉取 `query_audit_details`（单次最多 256 批，返回 `has_more`），追加记录并逐批推进持久化游标；`query_audit_log(id, query)` 过滤分页，`audit_summary(id, from_ms, to_ms)` 统计 total/allowed/blocked/isolated/rule_hits，`audit_timeline(id, from_ms, to_ms, bucket_ms)` 按 epoch 对齐桶聚合（仅返回非空桶）；删除盒同步清理审计日志与游标；
  - 新增 `AuditLogExportInfo`、`AuditLogExportFormat::{Jsonl,Csv}`、`Isobox::export_audit_log(id, query, dest)`（JSON Lines）与 `export_audit_log_with_format(id, query, dest, format)`（按过滤条件分页流式导出，保留全部匹配记录并忽略 query.limit，临时文件原子重命名，目标已存在报错）；CSV 输出固定 UTF-8 表头 `seq,timestamp_ms,pid,process,path,access,result,rule_index,rule_id,redirect`，按 RFC 4180 转义逗号/引号/换行（空可选字段输出空列）；`Isobox::prune_audit_log(id, before_ms)` 删除时间戳早于阈值的持久化记录并返回数量（`AuditLogStore::remove_before` 默认实现明确返回不支持，`FileAuditLogStore` 原子重写 JSONL），游标不因清理回退；
  - 尚未实现：按大小/数量轮转与自动保留期调度、压缩/加密与完整性校验、在存储层完成聚合（当前聚合扫描分页记录）、导出格式压缩/归档、审计实时推送/后台同步线程以及 TCP/UDP 网络决策与精确字节回传。
- **V3-31（基础，显式出站网络规则）**：已实现应用可注入存储的有序出站网络规则扩展与 helper/WFP 下发：
  - 新增 `NetworkRuleSet` / `NetworkRule` / `NetworkRuleAction::{Allow,Block}` / `NetworkProtocol::{Any,Tcp,Udp}` / `NetworkRuleMode::{Extend,AllowList}`；规则支持精确目标端口、CIDR、精确域名（不支持通配域名、端口范围和进程作用域），JSON 使用 `deny_unknown_fields`，最多 128 条；
  - 权重语义：基础 `NetworkPolicy` block=1、permit=10；`AllowList` 模式默认出站阻断=15、规则允许=20、规则显式阻断=30，因此显式阻断优先于规则允许和基础允许，规则允许可覆盖基础阻断；`Extend` 模式不添加默认阻断，仅叠加显式规则；
  - 新增 `NetworkRuleStore` 抽象、默认 `FileNetworkRuleStore`（`<box_dir>/network_rules.json`）以及 `Isobox::with_network_rule_store` / `with_rule_and_network_stores`、`box_network_rules` / `set_box_network_rules`；规则在 `start_session` 冻结，并在基础网络策略下发后通过 helper 独立 `--network-rules` 模式（`NetworkRulesRequest`）应用到 WFP；基础 `ApplyNetworkPolicy` 与 `DeleteBox` 会同步清理该盒的显式规则过滤器（独立 display name `<box_id>#network-rules`）；
  - `netplan::plan_network_rule_filters` 将端口/协议/CIDR/解析后的域名 IP 编译为 WFP 条件（协议、远端端口、地址掩码、账户 SID）；helper 在提权下解析精确域名并写入过滤器，失败时回滚本次新增并返回错误；
  - 尚未实现：出站端口范围、通配域名、进程作用域、Inbound 高级规则（显式入站规则基础见下）、ICMP 高级规则（显式类型/码/远端规则基础见下）、透明强制代理（本地 SOCKS5 与 fail-closed 直连阻断基础见 V3-32）、DNS 防泄漏（端口/IP 级基础见 V3-32）、连接/吞吐遥测、网络规则审计事件与真实提权 WFP/VM 运行验证；域名在应用规则时静态解析为 IP，DNS 变化需重新启动会话应用。
- **V3-31（基础，显式入站网络规则与端口范围）**：已实现显式入站规则、协议条件与本地端口闭区间：
  - 新增 `InboundRuleSet` / `InboundRule`（`enabled`、`action` 复用 `NetworkRuleAction`、`protocol` 复用 `NetworkProtocol`、`port`/`port_end` 表示本地监听端口或闭区间、可选远端 `cidr`）；最多 128 条，校验端口非 0、范围端点合法且 `port_end` 依赖 `port`；
  - `netplan::plan_inbound_rule_filters` 生成 ALE_AUTH_RECV_ACCEPT 过滤规则；显式允许权重 20 覆盖基础入站阻断（1），显式阻断权重 30 覆盖基础入站允许（10）与显式允许；`FilterRule` 新增 `local_port_range`，helper `add_wfp_filter` 支持 `FWPM_CONDITION_IP_LOCAL_PORT` 等值及 `FWP_MATCH_RANGE` 闭区间条件；
  - `RuleStore` 增加默认 `get_inbound`/`put_inbound`（兼容现有存储），`FileRuleStore` 持久化 `<box_dir>/inbound_rules.json`；新增 `Isobox::box_inbound_rules` / `set_box_inbound_rules`；helper 新增独立 `--inbound-rules` 模式与 `InboundRulesRequest`，`start_session` 冻结并下发，基础策略/`DeleteBox` 清理 `<box_id>#inbound-rules` 过滤器，失败回滚本次新增；
  - 尚未实现：入站进程作用域与域名、多段/非连续端口集合、ICMP 入站类型码规则以及真实提权 WFP/VM 运行验证；出站 `NetworkRule` 因兼容性约束仍仅支持单端口。
- **V3-31（基础，显式 ICMP 类型/码/远端规则）**：已实现按盒显式 ICMP/ICMPv6 类型、码与远端 CIDR 规则：
  - 新增 `IcmpRuleSet` / `IcmpRule`（`enabled`、`action` 复用 `NetworkRuleAction`、可选 `icmp_type` / `icmp_code`、可选远端 `cidr`）与 serde JSON 契约；`icmp_code` 需要 `icmp_type`，最多 256 条；`RuleStore` 增加默认 `get_icmp_rules`/`put_icmp_rules`（兼容现有存储），`FileRuleStore` 持久化 `<box_dir>/icmp_rules.json`，新增 `Isobox::box_icmp_rules` / `set_box_icmp_rules`；
  - 会话启动要求 `virtualization.files = true` + `virtualize`，物化 `icmp_rules.json`；helper 在 `ApplyVirtualizationPolicy` 中通过新 IOCTL `0x0022A030` 下发（wire version 1：box_id、SID、规则数及每条 enabled/action/type or `u32::MAX`/code or `u32::MAX`/family/prefix/16 字节地址），无效 SID、规则超限或编码非法时拒绝；
  - 驱动 WFP callout 维护按 SID 的显式规则表，在外发 Transport V4/V6 分类中按规则顺序匹配类型（字段 4）、码（字段 5）、远端地址与启用状态；命中 allow 放行、命中 block 阻断，未命中或无显式规则时回退既有基础 `ICMP_POLICIES`（含既有 echo 主题判定）；`REMOVE_BOX` 与卸载清理规则表；
  - 显式规则命中与基础 ICMP 策略拒绝写入 V3-27 审计 ring（`access=any`、`rule_index` 为显式规则索引或默认策略 `None`、`path` 形如 `icmp:8:0->203.0.113.9` / `icmp6:128:0->2001:db8::1`、`process` 为当前进程短映像名）；显式 allow 命中记 allowed，显式 block 与基础策略拒绝记 blocked，基础策略默认放行不记录；
  - 尚未实现：ICMP 入站规则、类型段/码段范围、ICMP 规则独立稳定 ID、审计持久化与真实提权 WFP/VM 运行验证；显式规则下发依赖 helper 应用文件虚拟化策略。
- **V3-32（基础，DNS 管控）**：已实现按盒 DNS 出站管控（明文 DNS 与可选 DoT）：
  - 新增 `DnsPolicy` / `DnsPolicyMode`（`allow-all`/`deny-all`/`allow-list`）、`servers`（最多 32 个，拒绝未指定/多播/广播地址）、`block_dot` 与校验/serde JSON；新增 `DnsPolicyStore` 抽象、默认 `FileDnsPolicyStore`（`<box_dir>/dns_policy.json`），`Isobox::with_dns_policy_store` 可注入存储，`box_dns_policy` / `set_box_dns_policy` 读写策略；
  - `netplan::plan_dns_policy_filters` 生成 WFP 过滤规则：`allow-list`/`deny-all` 阻断 TCP/UDP 53，`block_dot` 时阻断 TCP 853；`allow-list` 按服务器 IP 放行 TCP/UDP 53 及可选 TCP 853。权重位于普通网络规则允许之上、显式网络规则阻断之下，保证 DNS 锁定生效且显式阻断仍优先；
  - helper 新增独立 `--dns-policy` 模式与 `DnsPolicyRequest`（保持既有 helper 协议兼容）；`start_session` 冻结并在基础策略/网络规则之后下发；基础 `ApplyNetworkPolicy` 与 `DeleteBox` 同步清理 `<box_id>#dns-policy` 过滤器；下发失败时回滚本次新增；
  - 尚未实现：强制 SOCKS5 代理与 WFP connect redirect、经 443 的 DoH 识别/阻断、DNS 查询内容审计、策略冻结期间 resolver 动态变化处理（修改策略需下一次会话生效）与真实提权 WFP/VM 运行验证；当前仅按目标 IP/端口阻断，不能识别隧道化的 DNS。
- **V3-32（基础，本地强制 SOCKS5 代理）**：已实现每盒本地 SOCKS5 代理与 WFP fail-closed 直连阻断：
  - 新增 `ProxyPolicy` / `ProxyPolicyMode`（`direct`/`local-socks5`）、`DEFAULT_PROXY_PORT=10808`、`ProxyPolicyError`、`ProxyPolicyStore` 与默认 `FileProxyPolicyStore`（`<box_dir>/proxy_policy.json`）；`Isobox::with_proxy_policy_store` 可注入存储，`box_proxy_policy` / `set_box_proxy_policy` 读写策略；端口 0 表示会话绑定临时回环端口；
  - 新增 `Socks5Proxy` 回环 SOCKS5 CONNECT 服务（无认证，支持 IPv4/IPv6/域名目标，域名由主机侧解析），`proxy_env_vars` 生成 `ALL_PROXY`/`all_proxy`/`ISOBOX_PROXY=socks5h://127.0.0.1:<port>`，`ProxyStats`/`ProxyInfo` 记录活动/累计连接与上下行字节；`Isobox::proxy_status` 查询活动会话代理统计；`start_session` 绑定代理、将实际端口写入会话环境（覆盖策略 env 中的代理变量），会话结束时随会话注册表释放监听；
  - `netplan::plan_proxy_policy_filters` 生成 WFP 过滤规则：outbound 全阻断权重 28（高于基础/DNS/规则允许），仅放行 TCP 到 `127.0.0.1:<proxy_port>` 权重 29（低于显式网络规则阻断 30）；helper 新增 `--proxy-policy` 模式与 `ProxyPolicyRequest`，基础策略/`DeleteBox` 清理 `<box_id>#proxy-policy` 过滤器；客户端忽略代理变量直连会被 WFP 拒绝，无法静默绕过；
  - 尚未实现：内核 WFP connect redirect（不依赖应用读取代理环境变量的透明重定向）、上游代理/认证、UDP ASSOCIATE、HTTP CONNECT/DoH 识别、代理延迟/健康检查、活动流在会话结束时的强制中断（依赖对端关闭/沙盒进程终止）与真实提权 WFP/VM 运行验证；当前“强制”语义是代理环境变量 + WFP 阻断直连的 fail-closed 模式，不理解代理配置的应用会连接失败而不是被透明代理。
- **V3-33（基础，活动连接列表）**：已实现按会话查询活动 TCP/UDP 连接：
  - 新增 `ConnectionProtocol`、`TcpConnectionState`、`ConnectionInfo`（serde JSON 契约）及 `platform::net::list_connections_for_pids`；通过 Windows IP Helper `GetExtendedTcpTable`/`GetExtendedUdpTable` 读取 IPv4/IPv6 owner-PID 表，按活跃会话 Job Object 的 PID 集合过滤并稳定排序；
  - `Isobox::list_connections(box_id)` 要求盒存在活跃会话（否则 `SessionNotActive`）；TCP Listen 无远端地址/端口，UDP 无远端与状态；地址与端口由系统表字节序转换为主机顺序；`platform::net::list_connections_for_pids` 可独立按 PID 集合查询；
  - 尚未实现：上下行吞吐/速率采样（`network_metrics`）、历史桶、阻断计数、按进程/域名归因、驱动/WFP 侧连接事件与连接变化推送；当前只是 OS 连接表按会话 Job PID 的即时快照，存在采样竞态且依赖进程仍存活。
- **V3-35（基础，Authenticode 验签）**：已实现文件/进程 Authenticode 签名校验（嵌入式 + 系统 catalog）：
  - 新增 `SignatureStatus`（`valid`/`unsigned`/`untrusted`/`invalid`）、`ProcessSignature`（`path`、`status`、`signer`、`issuer`、可选 `failure_code`/`failure_reason`）、`SignatureError` 及 serde JSON 契约；
  - `signature::verify_signature(path)` 通过 `WinVerifyTrustEx` 校验文件嵌入式签名，无嵌入式签名时通过 `CryptCATAdmin*` 计算文件哈希并回退校验系统 catalog（SHA256，再尝试 SHA1），`verify_process_signature(pid)` 解析进程映像路径后校验；使用 `WTD_CACHE_ONLY_URL_RETRIEVAL` + `WTD_REVOKE_NONE`，不联网、不检查吊销，返回签名者 subject 与 issuer 显示名；按 HRESULT 区分无签名/不可信链/过期/吊销/摘要错误；
  - 新增 helper 提权验签通道：`--verify-process` 模式、`VerifyProcessRequest` 与 `HelperResponse.signature`；`helper_ops::verify_process_signature(pid)` 以提权句柄解析进程映像路径并执行同一嵌入式+catalog 验签；`Isobox::verify_process_signature(pid)` 在本地 `ProcessUnavailable` 时自动回退 helper，支持跨账户进程查询；
  - 尚未实现：时间戳验证、吊销检查、进程创建缓存、签名条件接入文件/注册表/网络规则与驱动/WFP 以及 VM 验证。

---

## UI 无关边界

v3 新增能力必须遵守以下边界，避免后续 UI 适配把表现层逻辑带进库：

| 库负责 | UI / 宿主应用负责 |
| --- | --- |
| 隔离执行、策略判定、安全错误码 | 页面、组件、配色、图标、字体、图表渲染 |
| 规范化的状态/查询/事件/审计数据结构 | 中文/英文文案、模板展示名与描述、单位格式化 |
| 时间戳（Unix ms）、字节数、枚举与稳定 ID | 相对时间、GB/MB 显示、时间线坐标轴 |
| 模板的 ID、版本、策略/规则内容、估算元数据 | 模板卡片、图标、营销文案与编辑表单布局 |
| 路径解析、文件层/差异层内容与统计 | 调用系统文件管理器打开目录、拖放与剪贴板 UI |
| 规则模型、校验、评估、模拟与审计事实 | 规则编辑器布局、未保存草稿状态、快捷键 |
| 权限请求事件与超时/记忆语义 | 询问对话框样式与用户交互呈现 |
| 查询过滤条件的结构化表示与分页游标 | 搜索框位置、排序控件外观、分页控件样式 |
| 稳定的 Rust API、serde JSON 模型与 C ABI 映射 | 选择 Tauri/HTTP/其他适配层，不把框架依赖放进库 |

v3 不引入 UI 框架、HTTP 服务、Tauri 命令、ChakraUI 或本地化资源；所有新模型保持 `serde` 可序列化，供未来 Rust 后端、C ABI 或 JSON 适配层复用。

## 能力清单

优先级说明：

- **P0**：不实现会让 UI 只能显示假数据、或导致快照/恢复数据不完整，必须先做。
- **P1**：UI 主流程（规则、日志、快照对比、运行态详情）需要。
- **P2**：交互式安全、代理、归档导入与高成本内核能力，可分批交付。
- 共统计 **39 项**：P0 12 项、P1 20 项、P2 7 项。

### 按设计画板索引

| 设计画板 / 区域 | 主要依赖能力 |
| --- | --- |
| `隔离总览` | V3-01、V3-06、V3-07、V3-09、V3-12、V3-13、V3-27、V3-29、V3-33 |
| `沙箱与创建向导` | V3-01、V3-02、V3-03、V3-04、V3-05、V3-10、V3-12、V3-25 |
| `沙箱详情 · Edge 浏览器` | V3-02、V3-06、V3-07、V3-08、V3-09、V3-11、V3-12、V3-14、V3-27、V3-29、V3-33 |
| `安全规则 · 网络控制` | V3-22、V3-23、V3-24、V3-25、V3-26、V3-31、V3-32、V3-34、V3-35、V3-36 |
| `拦截日志` | V3-10、V3-16、V3-17、V3-19、V3-20、V3-27、V3-28、V3-29、V3-30 |
| `快照与恢复` | V3-10、V3-13、V3-14、V3-15、V3-16、V3-17、V3-18、V3-19、V3-20、V3-21 |
| 侧栏“模板库”/“设置”（设计稿未单独出画板） | V3-04、V3-13、V3-25、V3-32、V3-37 |

### 1. 基础数据与盒生命周期

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-01 | 盒元数据与状态机 | 列表筛选“运行中/已冻结/已归档”；显示模板、路径、创建/启动时间 | 扩展 `BoxRecord`：`state`（`stopped`/`running`/`frozen`/`archived`）、`template_id`/`template_version`、`storage_path`、`created_at_ms`/`updated_at_ms`/`last_session_at_ms`；状态变更事件；旧 metadata 向后兼容 | P0 |
| V3-02 | 生命周期操作 | 冻结、清空、归档、恢复运行、结束会话 | `freeze_box`/`unfreeze_box`/`archive_box`/`unarchive_box`/`clear_box`；明确与 `BoxLock` 的并发规则、冻结是否挂起全部进程、清空是否要求先停止会话 | P0 / 依赖 V3-01、V3-08 |
| V3-03 | 会话结束自动清理策略 | 创建向导“会话结束自动删除差异层与临时文件” | 在盒策略中增加 `cleanup.on_session_end`（保留/清空虚拟层/清空全部盒数据），由库在会话结束、锁释放后执行并记录结果；不依赖 UI 监听事件后调用 | P1 / 依赖 V3-01、V3-15 |
| V3-04 | 每盒存储路径与磁盘池配置 | 总览显示 `C:\Sandbox` 池与不同盒路径（如 `D:\Sandbox\Build`） | 定义全局存储池/默认根目录与可选的每盒存储根；提供路径校验、卷空间查询与迁移；与 helper ACL、驱动 `box_dir` 保持一致 | P2（若必须真实支持多盘每盒路径则提前到 P1） |
| V3-05 | 盒归档导入/导出 | 沙箱列表“导入沙箱” | `export_box_archive`/`import_box_archive`：包含盒元数据、策略、模板引用、profile 与虚拟层；不含沙盒账户凭据/宿主绝对 ACL 授权；导入时路径穿越、reparse point 与符号链接校验 | P2 / 依赖 V3-04、V3-15 |

### 2. 运行时查询与控制

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-06 | 活动会话/运行态查询 | 侧栏活动隔离舱、总览运行数量、沙箱详情启动时间/根进程 | `list_sessions`/`get_session`：`box_id`、`session_id`、`root_pid`、`started_at_ms`、`exe_path`、运行状态；与持久化运行标记/OS 锁结合，区分正常停止与异常退出 | P0 |
| V3-07 | 进程树实时快照与指标 | 进程树表格：PID、父 PID、命令行、线程、句柄、CPU、内存、状态、启动时间、每进程连接数 | `query_processes(box_id, filter)` 返回 `ProcessInfo`；包含 `pid`、`ppid`、`exe_path`、`command_line`、`started_at_ms`、`thread_count`、`handle_count`、`cpu_time_ms`/`cpu_percent`、`working_set_bytes`、`private_bytes`、`status`；标明采样窗口，避免把累计值当瞬时值 | P0 |
| V3-08 | 单进程控制 | 详情页“结束进程”，运行中冻结/恢复 | `terminate_process(box_id, pid)`、`suspend_process`/`resume_process`；服务端校验 PID 属于该盒当前会话并防止 PID 复用误杀；发布对应进程事件 | P0 |
| V3-09 | 驱动/拦截引擎状态查询与健康事件 | 标题栏“驱动已连接”、总览“拦截引擎 · 运行中” | 高层 `driver_status()`：已安装/运行中/协议版本/能力位/最近错误；通过 helper 或专用只读通道供非提权 UI 查询；状态变化事件（断开、版本不匹配、重载）；不要求 UI 直接打开 `\\.\IsoboxControl` | P0 / 依赖 protocol capability 协商 |
| V3-10 | 长任务操作模型 | 快照创建/回滚、导入/导出、清理等耗时操作的进度与结果 | `OperationId`、`OperationState`（queued/running/succeeded/failed/cancelled）、进度事件与查询、`cancel_operation`；不与具体 UI 线程绑定，保持同步 API 与可订阅事件两种入口 | P1 / 依赖 V3-38 |

### 3. 虚拟层与存储

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-11 | 虚拟层/盒数据路径解析 | 详情页“打开文件层”、差异层路径显示 | `box_paths(box_id)` 返回 `box_dir`、`profile_dir`、`virtual_dir`、`tombstone_dir`、`snapshot_dir` 等规范化路径；只返回路径，不启动资源管理器 | P0 |
| V3-12 | 存储用量与分类统计 | 总览存储池、活动层/快照/可回收空间；详情层大小和构成 | `storage_report(scope)`：全局/每盒的 `profile_bytes`、`virtual_bytes`、`snapshot_bytes`、`reclaimable_bytes`、总占用；支持按可配置路径分类（例如 cache/download/temp）而不硬编码 UI 文案；可提供 `estimate_box_footprint(policy/template)` 供创建预览 | P0 / 依赖 V3-11 |
| V3-13 | 配额、清理与可回收空间 | 存储池 38.4/64 GB、自动清理、可回收 12.6 GB | 全局/每盒配额（字节或百分比）、清理策略（按年龄/大小/快照保留/临时层）、`reclaim_space` 与结果报告；容量阈值事件；配额不足时的失败语义明确 | P1 / 依赖 V3-12 |
| V3-14 | 差异层内容枚举与分类 | “浏览差异层”、写入构成 428 个文件/3 个快照 | 查询虚拟层与宿主差异条目：`path`、`change`（新增/修改/删除/重定向）、`size`、文件类型、来源层、是否墓碑；支持过滤/分页；注册表虚拟键值计数及可枚举摘要 | P1 / 依赖 V3-11、V3-15 |

### 4. 快照与恢复

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-15 | 快照覆盖虚拟文件层 | 快照、重置、恢复、导出与文件虚拟层一致 | 快照/恢复/重置/导出统一覆盖 `profile`、`<box_dir>\virtual`、墓碑与必要元数据；定义虚拟层路径映射、注册表 hive 一致性、reparse point 拒绝与失败回滚；更新现有 v2 测试与文档 | P0 |
| V3-16 | 快照元数据与查询 | 快照时间线、类型（手动/自动）、大小、文件数、注册表项数 | `SnapshotInfo`：稳定 `snapshot_id`、`label`、`box_id`、`created_at_ms`、`kind`（manual/auto/pre_restore）、`state`、`size_bytes`、`file_count`、`registry_value_count`、`parent_id`；查询支持过滤/排序 | P0 / 依赖 V3-15 |
| V3-17 | 在线快照与自动快照调度 | 运行中“新建快照”、每 20 分钟自动快照、回滚前自动快照 | 明确在线一致性机制（VSS、驱动冻结/落盘或等价暂停写方案）；配置自动快照间隔/开关、下次时间、`pre_restore` 快照；定义宿主进程关闭期间调度器行为与重启恢复语义 | P1 / 依赖 V3-15、V3-16、V3-38 |
| V3-18 | 保留策略与合并清理 | 保留最近 5 个、超出后自动合并/清理、编辑保留策略 | 每盒 `RetentionPolicy`：最大数量/最大字节/自动策略；手动快照不可被自动删除；合并/删除操作的结果与审计事件；保留策略变更接口 | P1 / 依赖 V3-16 |
| V3-19 | 快照差异对比 | 新增/修改/删除文件、注册表项、增减字节与大小 | `diff_snapshots(box_id, from, to)`：文件路径、变更类型、大小差、目录汇总；注册表键值变化摘要与明细；统计新增/修改/删除数量与释放空间；不返回 UI 文案 | P1 / 依赖 V3-15、V3-16 |
| V3-20 | 恢复预览与执行计划 | 回滚预览、移除目录列表、恢复到 10:15:32、保留当前快照/直接回滚、冻结并终止进程 | `preview_restore(box_id, snapshot_id)` 返回影响列表与预计释放；`restore_snapshot_with_plan` 支持 `preserve_current_snapshot`、保留当前安全规则/策略、活动会话处理（冻结/终止）与进度事件 | P1 / 依赖 V3-15、V3-16、V3-19、V3-10 |
| V3-21 | 快照导出/导入 | 页面“导出快照” | `export_snapshot_archive`/`import_snapshot_archive`：带清单与版本号的归档，校验路径安全、卷信息与签名/完整性（可选）；与盒导入区分 | P1 / 依赖 V3-15、V3-16 |

### 5. 规则与模板

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-22 | 有序规则模型 | 安全规则页面 12 条规则、顺序、启用状态、条件、动作、作用域 | 定义持久化规则 schema：规则 ID、类别（文件/注册表/网络/剪贴板/进程）、优先级、启用、条件（路径 glob、进程/子进程、签名、协议/域名/端口）、动作（allow/block/isolate/ask）、作用域、模板来源/覆盖、规则包版本；保留现有 `Policy` 兼容层 | P1 |
| V3-23 | 规则引擎与策略编译 | 规则按优先级匹配、文件隔离、网络阻断、规则变更保存 | 将有效规则编译为驱动/helper/WFP/UI 限制策略；确定性优先级与冲突语义；文件/注册表由驱动执行、网络由 WFP/callout 执行、剪贴板由 Job 限制或新机制执行；规则不支持的类别必须 fail-closed 或明确报告，不能静默忽略 | P1 / 依赖 V3-22；驱动协议升级 |
| V3-24 | 规则测试器/模拟器 | “模拟一次写入”显示将被阻止及命中规则 | 纯函数 `simulate_rules(box_id_or_draft, SyntheticRequest) -> Decision { action, matched_rule_id, reason_code }`；覆盖文件/网络/进程场景；无副作用、可单元测试；规则未保存草稿也可模拟 | P1 / 依赖 V3-22 |
| V3-25 | 模板库、继承/覆盖 | 创建向导四个模板；模板库页（设计稿未单独画出）；“重置为模板” | 模板存储：`template_id`、`version`、`rule_pack`/策略、可选估算元数据与不透明扩展信息；模板 CRUD/校验/版本；盒保存 `template_id` 与覆盖差异；`reset_box_to_template`；模板显示名/描述由 UI 层负责 | P1 / 依赖 V3-22 |
| V3-26 | 规则包导入/导出/版本 | “导入规则”、作用域“导出”、规则包版本 2026.04.2 | 规则包（JSON/TOML）schema、版本与迁移、校验、导入 merge/replace 策略、导出当前有效规则；导入不执行代码/不支持字段拒绝或显式降级 | P1 / 依赖 V3-22 |

### 6. 审计与观测

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-27 | 结构化审计事件通道 | 拦截日志逐条记录、详情页最近文件访问、概览实时拦截 | 驱动/helper/网络层产生 `AuditRecord`：`record_id`、`timestamp_ms`、`box_id`、`session_id`、`pid`/进程路径、类别、操作、目标（路径/键/域名/端点/端口）、命中 `rule_id`、结果（allowed/blocked/isolated/asked）、重定向位置、字节数、错误码；有界队列、丢弃计数与背压策略；与生命周期事件分离 | P1 / 依赖 V3-23；驱动/helper 协议升级 |
| V3-28 | 审计日志持久化与查询 | 拦截日志筛选（全部/已阻止/已隔离）、分页、时间范围、进程/规则搜索 | 审计存储（库内实现，不绑定 UI）：按盒/时间/类别/结果/进程/规则/目标过滤，游标分页、总数/聚合查询、保留期与轮转；宿主重启后仍可查询；访问敏感路径/隐私与日志完整性约束 | P1 / 依赖 V3-27 |
| V3-29 | 统计聚合与时间线 | 今日拦截 38、隔离写入 4.6 GB、网络阻断 17、60 分钟 5 分钟桶、峰值 | `audit_summary(scope, time_range)` 与 `audit_timeline(scope, interval)`：计数、字节数、每桶 blocked/isolated、峰值；提供原始聚合数据，不用 UI 文案/图表结构；详情页“最近文件访问”按进程/时间过滤 | P1 / 依赖 V3-27、V3-28 |
| V3-30 | 日志导出 | “导出 CSV” | 按查询条件导出审计记录：`export_audit_records(path, filter, format)` 支持 CSV/JSONL（或由 UI 用可迭代记录序列化）；字段稳定、UTF-8、含表头；导出操作审计 | P1 / 依赖 V3-28 |

### 7. 网络与代理

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-31 | 网络规则条件扩展 | 仅允许 443/80、允许/显式阻断域名与 IP、阻断优先、按进程/规则作用域 | 扩展网络策略/规则条件：TCP/UDP/ICMP、端口/端口范围、CIDR、精确/通配域名、显式阻断列表及优先级、进程作用域；交给 WFP/规则引擎编译；保持现有 `NetworkPolicy` 兼容映射 | P1 / 依赖 V3-22、V3-23 |
| V3-32 | 强制代理与 DNS 管控 | 本地 SOCKS5 127.0.0.1:10808、出站默认拒绝仅代理可达、经代理解析 DNS、代理设置与延迟 | 代理配置模型（上游地址、认证、端口映射、DNS 策略）；强制沙盒流量重定向到代理（需要 WFP connect redirect/驱动支持与代理进程/helper）；代理健康检查、延迟/转发字节统计；不可用时按策略 fail-closed 或告警，禁止静默直连 | P2 / 依赖 V3-23、V3-31；需要新驱动/代理设计评审 |
| V3-33 | 连接与吞吐遥测 | 详情页网络活动上下行速率、连接列表（域名/IP/端口/速率）、18 连接/17 阻断 | 连接跟踪与采样：`list_connections(box_id)`、`network_metrics(box_id, window)`、历史桶（rx/tx bytes/s、连接数、阻断数）；按进程归因；采样与内存上限；仅提供结构化数据，不绘图 | P1 / 依赖 V3-27、V3-31；连接归因需驱动/WFP 能力 |

### 8. 交互与高级隔离

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-34 | Ask 权限询问 broker | 剪贴板“复制到宿主机 → 询问后放行”、安装程序降权“询问” | `PermissionRequest`（请求 ID、盒/进程、类别、目标、候选规则、超时、默认拒绝）通过事件/回调交给宿主；`respond_permission(request_id, decision, remember_scope)`；超时/宿主不可用默认拒绝；会话/规则/进程范围记忆；请求不可被沙盒进程伪造；审计结果 `asked` | P2 / 依赖 V3-23、V3-27；需要驱动→用户态异步请求通道与安全评审 |
| V3-35 | 进程签名与信任判定 | “禁止未签名外联”、签名无效的子进程阻断 | `verify_process_signature(pid/path)` / 进程创建缓存：签名状态、签名者/发布者、证书链、时间戳、失败原因；规则条件可引用 `signed`/`unsigned`/发布者；与进程事件、网络/文件规则联动 | P2 / 依赖 V3-31；需要 Authenticode/WinVerifyTrust 与内核策略联动 |
| V3-36 | 系统调用/驱动细粒度规则 | 规则分类“进程与驱动”“系统调用” | 需要新增内核拦截/策略评估面（系统调用/驱动加载/句柄操作规则）；先做可行性与威胁模型评审，定义受支持的最小规则集；不支持的行为必须明确失败而非伪保证 | P2 / 待专项架构评审；不建议作为首版 v3 承诺 |

### 9. 适配契约

| ID | 能力 | UI 场景 | 库接口方向（UI 无关） | 优先级 / 依赖 |
| --- | --- | --- | --- | --- |
| V3-37 | 数据契约、错误码与能力协商 | 所有页面需要稳定字段、错误提示基础、驱动能力提示 | 所有公共模型 `Serialize`/`Deserialize` 与 schema 版本；结构化错误码 + 详情（UI 自行本地化）；`capabilities()` 报告库/驱动/helper 协议版本与可选能力，旧驱动缺失能力时 fail-closed 或返回明确降级状态 | P0 |
| V3-38 | 查询/分页与事件分类约定 | 各列表搜索/筛选/分页、实时刷新、长任务进度 | 统一查询模型：过滤器、排序键、游标/分页、总量；事件分类（生命周期/审计/权限请求/操作进度/驱动状态）及订阅过滤；保持 `std::sync::mpsc` 兼容，不绑定异步运行时 | P0 |
| V3-39 | C ABI/JSON 适配层补齐 | 若未来 UI 宿主不是 Rust 直连而使用 C ABI/JSON | 为 v3 查询/控制/事件/操作进度/权限响应提供稳定的 JSON 编组与 C ABI 函数（或薄适配层），不把 Rust 内部类型暴露给 C；具体覆盖范围按 UI 宿主技术栈决定 | P2 |

---

## 横切约束与实施波次

### 数据与安全约束

- v2 的 `Policy` 与现有 API 在过渡期保持可用；v3 规则/模板能力以新字段/新版本 schema 引入并定义迁移。
- 所有涉及路径的输入（快照名、归档条目、导入规则、虚拟层相对路径）必须做绝对路径/`..`/reparse point/符号链接校验。
- 快照、归档导入导出、审计日志和权限询问都要防沙盒内进程伪造或跨盒访问；任何无法执行的新策略都不能静默放行。
- 驱动新增审计、规则评估、连接跟踪、代理重定向、快照冻结/询问通道时，升级驱动协议版本并在 `capabilities()` 中声明；版本不足时相关功能明确失败或报告降级状态。
- 保留 TDD：纯逻辑（规则匹配、差异统计、归档清单、时间线聚合、分页、权限决策缓存）在宿主机单元测试；真实账户/ACL/驱动行为在管理员 os-tests 与测试签名 VM 矩阵中验证。

### 建议波次

1. **波次 1（P0，共 12 项）**
   - 修正快照/恢复/重置/导出对虚拟文件层的覆盖（V3-15），增加快照元数据（V3-16）；
   - 盒状态与生命周期（V3-01、V3-02）、会话查询（V3-06）、进程树指标与单进程控制（V3-07、V3-08）、驱动状态（V3-09）；
   - 路径解析与存储统计（V3-11、V3-12）、稳定契约与能力协商（V3-37、V3-38）。
2. **波次 2（P1，规则/日志/快照工作流）**
   - 规则模型、引擎、模拟器、模板与规则包（V3-22 至 V3-26）；
   - 审计事件通道、持久化查询、聚合时间线、导出（V3-27 至 V3-30）；
   - 自动/在线快照、保留、差异、恢复计划、快照归档（V3-17 至 V3-21）；
   - 自动清理、长任务、配额、差异层枚举、规则网络条件与连接遥测（V3-03、V3-10、V3-13、V3-14、V3-31、V3-33）。
3. **波次 3（P2，高成本/安全敏感能力）**
   - 强制代理与 DNS 管控（V3-32）、Ask broker（V3-34）、签名校验（V3-35）；
   - 每盒存储/归档导入导出（V3-04 待做；V3-05 盒归档基础已实现）、系统调用/驱动细粒度规则（V3-36，先评审）；
   - C ABI/JSON parity（V3-39，按 UI 宿主选型推进）。

### 明确不放进库的内容

页面布局与组件、视觉主题（含 ChakraUI）、本地化文案与模板展示名、图表绘制、快捷键/搜索框交互、未保存表单草稿、询问对话框样式、调用系统文件管理器打开目录、UI 刷新定时器与缓存展示。这些由未来 UI 项目基于库提供的结构化数据和事件实现，库不反向依赖 UI 设计稿或具体前端框架。

## 暂缓 v3 时的应用层边界

如果不立即实现 v3，后续应用可以承担一部分表现层和业务编排，但**不能把所有 v3 能力都搬到应用层**。内核执行、驱动决策数据、特权操作和跨进程一致性仍然必须由库、helper 与驱动提供。

### 可以后置到应用层的内容

| 能力 | 应用层做法 | 限制 |
| --- | --- | --- |
| 模板库/模板显示与编辑 | 应用数据库保存模板，按现有 `Policy` 字段生成 TOML/策略 | 只能使用 v2 已有字段；模板继承、规则包、自动清空等仍不可用 |
| 列表搜索/筛选/分页/排序 | 应用对 `list_boxes`/`list_snapshots` 结果做展示层处理 | “运行中/已冻结/已归档”若只是应用侧标签，不代表库的生命周期语义 |
| UI 布局、本地化、图表、CSV 格式 | 应用自行渲染和格式化 | 拦截日志、时间线、网络速率等没有底层数据源时只能显示空态/示例数据 |
| 多存储根/盘符展示 | 应用可为每个根目录建立独立 `Isobox` 实例并聚合列表 | 需要应用自己维护 BoxId → 根目录映射、删除路由与跨实例列表；不是 v3 的单库多池模型 |
| 应用侧元数据、标签、归档展示 | 应用数据库按 BoxId 保存，并订阅删除事件清理 | 不改变库中盒的实际运行状态；归档/冻结不能只改展示标签 |
| 文件层浏览/粗略大小统计 | 应用扫描盒目录并在 UI 中打开路径 | 需要先补齐稳定路径访问器；虚拟层/墓碑语义、配额和清理不能靠 UI 猜测（见下文修正项） |
| 规则编辑器与模拟 UI | 应用保存草稿并展示校验/模拟结果 | 文件和注册表规则已有驱动执行；模拟仍只能是应用侧预览，不能宣称未实现的规则类别已生效 |

### 不能在应用层可靠实现的内容

以下能力缺少数据源或安全边界，放在应用层只能是绕过库的脆弱实现，不能作为正式能力：

- **文件/注册表/剪贴板/进程规则执行**：驱动已支持有序文件、注册表与进程创建规则执行（V3-23 基础）；剪贴板规则执行仍缺失，用户态 hook 或独立服务无法可靠约束不可信沙盒进程。
- **拦截审计日志、规则命中和时间线**：文件/注册表规则命中及默认隔离/拒绝决策审计通道（V3-27 基础）已实现，审计详情 v2 已回传文件隔离重定向目标与文件/注册表规则稳定 ID，显式/基础 ICMP 决策也已写入审计 ring；可注入持久化审计日志、驱动增量同步、过滤分页查询、汇总与时间线基础（V3-28/V3-29）以及 JSONL 过滤导出与按时间清理（V3-30 基础）已实现；TCP/UDP 过滤规则网络决策、精确字节数、日志轮转/压缩加密与实时推送仍未实现，应用层无法自行补齐这些内核事实。
- **端口规则、显式阻断优先、强制 SOCKS5 代理、DNS 防泄漏、连接/吞吐遥测**：显式出站端口/协议/CIDR/精确域名与阻断优先、显式入站协议/本地端口范围/CIDR 规则已实现（V3-31 基础），按 IP/端口的 DNS 锁定已实现（V3-32 基础），本地 SOCKS5 代理与 WFP fail-closed 直连阻断已实现（V3-32 基础），活动连接列表已实现（V3-33 基础）；出站端口范围、通配域名、进程作用域、透明 WFP connect redirect、上游代理/认证、DoH 识别、吞吐/阻断统计、历史桶与连接事件仍缺失，应用自建 WFP/代理会与库的策略和安全边界分离。
- **Ask 权限询问、进程签名校验、系统调用规则**：进程签名（嵌入式 + catalog）验签基础（V3-35）已在库中实现；Ask 权限询问与系统调用规则仍需内核/驱动与用户态的同步决策通道，签名条件接入驱动/WFP 规则也需后续联动，应用层无法自行拦截并等待用户响应。架构与威胁模型评审（Ask broker 通道、WFP connect redirect、系统调用/驱动规则可行性、签名条件内核化、近期内核 VM 验证缺口）见 `docs/v3-kernel-special-review.md`。
- **运行中会话冻结、整盒进程控制、非提权驱动状态查询**：单进程 `terminate_process`/`suspend_process`/`resume_process`、`freeze_box`/`unfreeze_box` 与只读 `driver_status` 已在库/helper 中实现；整棵 Job 树的原子挂起仍通过 helper 批量调用完成，Job 句柄本身不暴露，应用直接 `OpenProcess`/访问控制设备仍受权限限制并带来 PID 复用风险。
- **运行中/自动快照、回滚时冻结/终止进程**：现有快照/恢复/重置要求无活动会话，且没有与驱动协同的一致点或 VSS/冻结机制；应用不能安全替换正在使用的 profile 和虚拟层。
- **存储配额强制执行、自动清理策略的隔离语义**：应用可以统计和触发清理，但在线写入期间限制虚拟层/临时层增长必须由驱动或 helper 协同。

### 如果暂缓 v3，现在需要改正/确定的点

1. **修复快照、恢复、重置、导出不包含文件虚拟层的问题**
   - `snapshot::create` 只复制 `profile_dir`，`restore` 只替换 profile，`reset` 只清空 profile，`export` 只允许 profile 相对路径；`<box_dir>\virtual` 未纳入。
   - 这是现有 v2 文件虚拟化与数据生命周期的衔接缺口，不修会导致启用虚拟化后的快照/清空**静默丢失虚拟文件**。必须先补实现与测试，且未来引用库快照的应用才能信任数据。
2. **提供稳定的路径/布局访问器**
   - `Layout` 当前公开 `box_dir`/`profile_dir`/`snapshots_dir`，但没有 `virtual_dir`/墓碑/虚拟层路径访问器；应用只能硬编码 `box_dir.join("virtual")`，耦合内部布局。
   - 至少增加 `box_paths(box_id)` 或 `Layout::virtual_dir` 等只读访问器，明确哪些路径是稳定契约；只返回路径，不替应用启动文件管理器。
3. **修复 `SessionEnded` 与盒锁释放的顺序**
   - 当前会话监控线程在闭包结束前发布 `SessionEnded`，而 `_lock` 在闭包返回时才释放；应用若按事件立即调用 `reset_data` 实现“会话结束自动清空”，可能与仍持有的锁竞争并得到 `SessionActive`。
   - 若不在库内实现自动清理策略，至少要保证事件发布前释放锁，或提供由库管理的清理钩子/结果事件；否则应用层无法可靠复刻该行为。
4. **不要在应用层复制容器内部的提权/驱动扩展**
   - helper 的命令集是固定枚举（`HelperCommand`），驱动协议也是固定版本与 IOCTL 集；应用如果要新增特权操作，只能另建提权组件或第二个驱动，会绕过现有 helper 信任模型并与 `isobox-fs` 服务/设备冲突。
   - 因此诸如在线快照、规则执行、审计、询问、代理重定向这类能力，若暂缓开发，就应明确标记为“未实现/不可用”，不要以应用层直连内部文件、锁文件或控制设备的方式假装支持。
5. **稳定应用适配契约（若后续 UI 独立于本仓库发布）**
   - 公共模型应继续以 serde/JSON 为边界，避免让外部应用依赖 `Layout` 内部目录结构、`EventHub` 内存事件或错误字符串文本；为长期独立发布的适配层增加 `schema_version`/结构化错误码/能力查询时，应保持 v2 字段兼容。
   - 当前的 `EventHub` 不持久化、无 replay；如果未来 UI 需要审计级事件，不能把现有生命周期事件流当作日志库，需按 V3-27/V3-28 在库内实现。
   - C ABI 当前没有 `ensure_driver`/`uninstall_driver`，错误也只以字符串返回；如果未来 UI 宿主不采用 Rust 直连而走 C ABI，应先明确适配层范围，或在后续库版本中补齐（V3-39）。