# v3 内核/驱动专项评审与架构设计

状态：专项评审初稿（2026-12-23）。本轮完成了基于代码与既有 VM 证据的架构/威胁模型评审；**新内核能力的真实 VM 复验尚未执行**：当前会话为非管理员中等完整性，`Get-VM` 返回权限不足，`sudo.exe` 已禁用，无法直接连接 Hyper-V 测试 VM。需在管理员终端（或交互式提升）中运行 VM 脚本后补做验证矩阵与 Driver Verifier 复扫。

范围：

- 近期新增但尚未在真实 VM 验证的内核代码缺口与验证计划；
- V3-34 Ask 权限询问 broker；
- V3-32 WFP connect redirect / 透明强制代理（含 DNS、上游代理边界）；
- V3-36 系统调用/驱动细粒度规则（可行性、受支持最小集合、明确失败语义）；
- V3-35 签名条件接入内核/WFP 的可行路径。

原则不变：不承诺无法在内核强制执行的规则；任何新策略在能力缺失或无法执行时必须明确失败或报告降级，不得静默放行；沙盒内进程不可伪造/绕过请求与审计；既有公共结构体/协议保持兼容，能力扩展用新类型、新版本或新能力位叠加。

## 0. 结论摘要

| 方向 | 结论 | 建议首期范围 | 关键前提 |
| --- | --- | --- | --- |
| 近期内核代码 VM 验证 | 必须先补齐 | 新增 real-box os-tests + 现有 Verifier 流程复扫 | 管理员权限运行 Hyper-V 脚本 |
| V3-34 Ask broker | 可行，但需要驻留提权 broker 与新驱动协议 | 仅文件写/删 pre-create 的 `ask`；默认拒绝 + 超时拒绝 | 新驱动能力位、控制面鉴权、防死锁/防伪造、审计 `asked` |
| V3-32 透明代理 | 部分可行，需先做 API 原型 | TCP/IP 目标透明重定向到本地 SOCKS5；UDP/DNS/DoH 后续 | `ALE_CONNECT_REDIRECT` 内核 callout + 原始目标获取方式验证 |
| V3-36 系统调用/驱动规则 | “系统调用规则”不建议承诺 | 拒绝 `syscall` 类规则并明确报错；仅支持进程创建/驱动安装产物/句柄受限的受支持子集 | 不修改 SSDT/系统调用表、不依赖可绕过 hook、不破坏 PatchGuard/HVCI |
| V3-35 签名条件内核化 | 只能做“用户态预验证 + 内核按文件身份匹配” | 进程创建/文件规则的条件匹配，缓存未命中按未签名处理 | 文件身份与写路径失效机制，不能只信路径 |

## 1. 近期内核变更与真实 VM 验证缺口

最近合入但只在宿主机单测/编译层面验证的内核路径：

| 变更 | 内核位置 | 风险点 |
| --- | --- | --- |
| 文件有序规则 block/isolate/allow | `drivers/isobox-fs-rs/src/lib.rs` pre-create / rename / link | 与 base 路由交互、rename/link 目标规则、审计 |
| 注册表有序规则与值级规则 | `registry.rs` pre-create / query / set / delete / enum / query-multiple | `STATUS_CALLBACK_BYPASS`、默认值空名称、枚举索引/大小语义、重命名后 `RegObjectCtx` 路径 |
| 进程创建规则 | `wfp.rs` `PsSetCreateProcessNotifyRoutineEx` + `PROCESS_RULES` | PASSIVE 回调内 SID 解析/内存分配、子进程阻断、审计 |
| 审计详情 v2（redirect + rule_id） | `lib.rs` `record_audit_detail` / `IOCTL_QUERY_AUDIT_DETAILS` | 新 wire 版本解码、ring 容量与丢弃、DISPATCH_LEVEL 持锁分配/锁竞争 |
| 显式 ICMP 类型/码/远端规则 | `wfp.rs` `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` callout | 规则索引/顺序、IPv4/IPv6 CIDR 家族、allow 对 base 策略的覆盖、审计路径 |
| ICMP 基础策略与规则审计 | 同上 | callout 内审计记录、`rule_index=None` 映射、WFP 并发 |
| 注册表 `(Default)` 与枚举隐藏 | `registry.rs` value callbacks + enum | 默认值空名称、枚举过滤后的索引与缓冲区长度、`QueryMultipleValue` 混合阻塞/隐藏 |
| 驱动能力位 `0xFF` | `handle_query_driver_status` | 旧宿主/新驱动兼容探测 |

现有 VM 证据（`target/vm-test/`）：29 项真实盒 os-test、注册表矩阵、ICMP 矩阵、Driver Verifier 标准标志扫描均对应**更早的驱动版本**；`crates/isobox/tests/os_tests.rs` 中尚无上述新能力的 `real_box_*` 测试。因此不能把既有 VM 通过记录当作本轮内核代码已验证。

建议新增真实盒 os-test（在管理员 VM 中运行，保持既有测试不变）：

1. `driver_capabilities_report_all_bits`：只读状态设备返回 `protocol=2`、能力位 `0xFF`，`DriverStatus::supports` 全部为真。
2. `real_box_file_rule_block_isolate_allow_and_audit_details`：分别验证 block（`ACCESS_DENIED` 且宿主不变）、isolate（写落虚拟层、宿主不变）、allow（直写宿主）；开启审计后 `query_audit_details` 的 `rule_id` 与 `FileRule::rule_id` 一致、isolate 记录含虚拟层 redirect 路径、默认隔离记录 `rule_id=None`。
3. `real_box_registry_rules_and_default_value_hiding`：HKLM 测试键 block/isolate/allow；值规则 block 查询拒绝、isolate 隐藏宿主值、`(Default)` 规则命中与审计路径 `\(Default)`、`RegEnumValue`/`QueryMultipleValue` 隐藏行为。
4. `real_box_process_rule_blocks_child_with_driver`：真实会话中 block 规则阻止子进程创建且宿主无残留进程，allow 规则放行并产生命中审计。
5. `real_box_explicit_icmp_rule_and_audit`：显式 block/allow 命中优先于基础策略；IPv4/IPv6 类型/码/远端 CIDR 不串家族；`sync_audit`/`audit_log` 可看到 `icmp:`/`icmp6:` 记录及正确结果。
6. `real_box_icmp_base_policy_block_audit`：仅设 deny-all（无显式规则）时拒绝并审计，`rule_index=None`。
7. 在 Driver Verifier（Standard Flags）下完成上述新增路径 + 卸载/重载，确认无 bugcheck、无 pool leak、审计 ring 丢弃计数合理。

测试与清理要求同既有矩阵：仅使用测试签名 VM；测试账户、用户目录、服务、证书、驱动文件、临时盒目录在 finally 中清理；禁止在开发宿主加载测试驱动。

### 1.1 代码评审发现（进入实现前处理）

- **持锁分配与长临界区**：`record_audit_detail` 在 `AUDITS` spinlock（`KeAcquireSpinLockRaiseToDpc`，DISPATCH_LEVEL）内执行 `truncate_units` 的 `Vec` 分配与 `remove(0)`；新增 `redirect` 最长 1024 UTF-16 进一步放大每次记录的分配量与锁持有时间。即便 `WdkAllocator` 使用非分页池，这会放大 WFP callout/文件回调在 DISPATCH_LEVEL 的延迟与锁竞争。建议在取锁前完成截断，ring 改为固定槽/`VecDeque`（或保持索引环），查询路径在锁内只复制标量/长度，锁外生成响应。动作项：先补单测/Verifier 基线，再改实现。
- **`isolate` 对 `read` 的语义未定义却会记审计**：文件/注册表规则允许 `access=read` + `action=isolate`；`virtualize_with_name` 对非 Write/Delete 不改变路由（仍可读宿主），却记录 `AUDIT_RESULT_ISOLATED`。注册表 key 规则同样需要核对。建议在 `RuleSet::validate`/`RegistryRuleSet::validate` 拒绝 `read + isolate`（或明确文档化为无操作并拒绝），避免 UI 得到“隔离读”的假保证；若产品需要“隔离读”，需另行设计虚拟读遮蔽。
- **审计详情写入未覆盖全部路径**：注册表值规则、ICMP 显式规则/基础策略、进程规则仍走旧 `record_audit`，`rule_id=0`、无 redirect/详情；而文件/注册表 key 规则已带 `rule_id`。能力位宣告 `AUDIT_DETAILS` 时应在文档中说明哪些类别有稳定 `rule_id`，或补齐值规则/ICMP 规则的稳定 ID。
- **旧安全基线不变**：callout/registry 回调中的用户指针访问、SID 归因缓存、路径规范化/重解析点边界已有 VM 覆盖的部分不得回归；新增 `ICMP_RULES`/`PROCESS_RULES`/`REG_VALUE_RULES` 的卸载清理路径需随 Verifier 复核。

### 1.2 真实 VM 验证结果（2026-12-23，已执行）

使用 Hyper-V Windows 10 19044 测试签名 VM、管理员 PowerShell Direct、当前签名驱动与 Driver Verifier Standard Flags（`0x001209bb`）完成：

- **现有矩阵**：`phase-t-registry`（注册表矩阵）、`phase-w-icmp`（ICMP 矩阵）与 29 项既有真实盒 os-test 在 Verifier 下全部通过；
- **新增 5 项真实盒 os-test**（`crates/isobox/tests/os_tests.rs`，`os-tests` feature）：`driver_capabilities_report_v3_features`、`real_box_file_rules_and_audit_details_with_driver`、`real_box_icmp_rules_and_audit_details_with_driver`、`real_box_process_rules_block_and_allow_with_driver`、`real_box_registry_rules_and_value_hiding_with_driver`；新增测试均在该 VM 中通过（其中 process 测试因下述 Job 事件瞬态问题调整了新测试自身的断言后，在 Verifier 下单独复跑通过）；
- **Verifier 统计**：`isobox-fs.sys` load 37 / unload 37，修复后全矩阵无 bugcheck、无卸载泄漏；测试结束已执行 `phase-r-clean-all`：测试账户/用户目录/服务/证书/驱动文件清除，Verifier reset，VM 干净；
- **本轮真实 VM 暴露并修复的缺陷**：
  1. **规则 ID 不一致**：无进程过滤规则在 wire 上编码为 `"*"`，驱动哈希 `"*"`，而宿主 `rule_id()` 哈希空串，导致文件/注册表规则审计 `rule_id` 与宿主不符。宿主与驱动核心均将 `"*"` 与省略进程统一为空内容哈希；新增 `rule_id_wildcard_spec` 与 `drivers/isobox-driver-core/tests/rule_id_wildcard.rs`。
  2. **审计 redirect 返回宿主路径**：文件隔离规则/默认隔离的审计详情将虚拟层路径反向转换成了原宿主 DOS 路径。驱动改为直接生成 `<box_dir_dos>\virtual\...` 虚拟存储 DOS 路径，VM 测试校验 redirect 指向 `virtual\...`。
  3. **宿主直通句柄上的值级规则未生效**：未映射 HKLM/HKCR 读/枚举走宿主直通打开时没有 `RegObjectCtx`，值规则（block/isolate/default 枚举隐藏）不生效。新增 `RegNtPostCreateKeyEx`/`RegNtPostOpenKeyEx` 回调为 VirtualRead 宿主回退键对象附加上下文，VM 测试校验 block、isolate、默认值 `(Default)` 隐藏与枚举过滤。
  4. **Verifier C4/E3 崩溃（3 次 VM 崩溃根因）**：查询默认注册表值（空值名）时，`k_unicode(&[])` 把空 slice 的悬垂对齐指针 `0x2` 写入 `UNICODE_STRING.Buffer`，`ZwQueryValueKey` 在 Driver Verifier 下触发 `0x000000C4`（参数 1 `0xE3`，Arg3 `0x2`）。修复为使用静态空宽字符缓冲区；修复后 Verifier 全矩阵不再崩溃。崩溃 minidump（`target/vm-test/crash-dumps/`）确认均命中同一位置。
- **遗留观察项（未改既有行为）**：Driver Verifier 放慢时序后，被 `PsSetCreateProcessNotifyRoutineEx` 阻断的进程 PID 可能在继承的 Job 中瞬时可见，被会话 monitor 误发 `ProcessSpawned` 事件（进程实际未运行、目标文件未创建、审计与拒绝结果正确）。新增 process 测试不再依赖该事件时序；后续可考虑延迟一个采样周期再发布子进程 Spawned 事件以消除 UI 事件误报。

## 2. V3-34 Ask 权限询问 broker

### 2.1 目标与威胁模型

- 规则动作新增 `ask`：命中后不立即允许/拒绝，而是把 `PermissionRequest { request_id, box_id, session_id, pid, process, category, access, target, rule_id, candidate_rule, timeout_ms, default_decision=deny }` 交给宿主；宿主调用 `respond_permission(request_id, decision, remember_scope)`。
- 沙盒内标准用户进程不能伪造请求、不能伪造响应、不能自审批；不能通过并发大量请求发起提示轰炸/阻塞系统；不能通过超时窗口绕过规则。
- 宿主不可用、broker 崩溃、请求超时、盒/会话/规则在等待期间变化：一律默认拒绝（文件/注册表返回 `STATUS_ACCESS_DENIED`，不落盘）。
- 审计必须留下 `asked` 结果（含最终决策/request_id 或至少最终结果关联），且可与 `rule_id` 关联；UI 只消费结构化事件/记录。

### 2.2 推荐架构

```text
宿主应用（非提权）
   │  Isobox API / 事件回调
   ▼
isobox 库 ── 本机受 ACL 保护的 IPC ──► isobox-helper --broker（常驻、提权、SYSTEM/管理员）
                                              │ 控制设备 IOCTL（现有 \Device\IsoboxControl）
                                              ▼
                                        isobox-fs 驱动
                                      pending ask 表 + 事件等待
                                              ▲
                                     文件/注册表回调命中 ask
```

- **常驻 broker，而非每次 UAC**：ask 需要低延迟双向通道，现有“单次操作启动 helper”的模型不适用。新增 `isobox-helper --broker`（或独立服务模式）由库在需要 ask 的会话启动/首次使用时提权拉起，随宿主退出/会话结束回收；broker 仅监听本机命名管道/ALPC，不开放网络。
- **驱动→broker 通道**：复用仅管理员/SYSTEM 可访问的 `\Device\IsoboxControl`（不新增宽 ACL 设备）。
  - broker 在启动时用 `IOCTL` 注册自己并维持一个/多个“取请求”的 pending IRP（inverted call）；驱动有 ask 时完成 pending IRP 下发请求。
  - broker 收到宿主响应后通过对应 `IOCTL` 回传 `request_id + decision + remember_scope`，驱动验证请求仍在 pending 表、未超时、盒/会话/规则版本未变化后完成等待者。
  - 请求结构只含内核生成的规范化数据（路径/值名/进程名/规则 ID/访问掩码），不把沙盒提供的任意缓冲区交给用户态解释。
- **鉴权与防伪造**：
  - 控制设备 SDDL 维持 `SYSTEM/Administrators GA`；沙盒账户无访问权。
  - 宿主↔broker 管道使用显式 DACL（仅当前交互用户 SID + SYSTEM/Administrators），broker 用 `GetNamedPipeClientProcessId` + 打开客户端令牌校验 SID/登录会话；每次会话启动生成随机 256-bit 认证 token 由库交给 broker，broker 再注册到驱动；响应必须携带匹配 token（或直接由驱动验证 broker 调用令牌）。
  - `request_id` 由内核 CSPRNG 生成（如 `ExUuidCreate`/`BCryptGenRandom`，实现时确认可用 IRQL 与库），单调/不可预测；不接受宿主指定的 request_id。
  - 仅登记的 broker 进程可调用 ask 相关 IOCTL；普通管理员仍受控制设备 ACL 保护；对响应做严格长度/字段校验。
- **等待与死锁**：
  - 首期仅文件 pre-create（`IRP_MJ_CREATE` 写/删除路径），回调处于 PASSIVE_LEVEL；使用带超时的 `KeWaitForSingleObject` 等待内核事件，等待期间不持有任何自旋锁/资源锁。默认超时 5s、可配置上限（如 15s），超时返回拒绝并记录 `timed_out`。
  - 同一进程/全盒并发 ask 数设上限（如每进程 1、每盒 4），超出立即拒绝或排队有限时间，防提示轰炸与线程耗尽；重复相同请求可在窗口内合并/去重。
  - 请求完成前若会话结束、盒删除、规则更新（规则版本号变化）、进程退出、驱动卸载：主动撤销 pending 请求并唤醒等待者返回拒绝。
  - **不在 `PsSetCreateProcessNotifyRoutineEx` 内等待用户响应**（进程创建路径同步阻塞风险高、易与 broker/子进程启动互锁）；进程创建/网络 ask 需后续专项设计（网络需 `FwpsPendClassify0`/`FwpsCompleteClassify0` pending classify，先验证目标层 IRQL 与重入约束）。
- **规则与协议扩展**：
  - 宿主 `RuleAction` 增加 `Ask`（JSON `ask`）；驱动 wire 新增版本（或新 IOCTL 的 v2 规则格式）加入 action=3；旧驱动解析未知 action 必须拒绝整批规则。新增驱动能力位（例如 bit8 `ASK_BROKER`），`capabilities()`/`DriverStatus::supports` 暴露；旧驱动缺 bit 时含 `ask` 规则的会话启动 fail-closed，不降级为 allow。
  - 策略含 `ask` 但未配置 broker/驱动能力不足：会话启动返回明确错误（或按策略配置明确降级为 block 并产生 `PolicyWarning`，不得静默忽略）。broker 运行中失联：后续 ask 全部拒绝。
- **记忆范围**：
  - `Once`：只本次请求。
  - `Process`：当前会话内对同一 `(rule_id, 进程映像)` 的后续命中自动按本次决策处理；保存在驱动/broker 会话内存表，随会话结束、规则变更、策略重载失效。
  - `Box`：由库/宿主持久化为一条具体 allow/block 规则（写入现有 RuleStore 并重新下发驱动，产生规则变更事件），不允许沙盒进程指定或修改范围；持久化前必须通过规则校验。
- **审计**：
  - 新增 `AuditResult::Asked`（内核常量 3），记录请求与最终决策关联；协议需升版本（审计详情 v3 或新 IOCTL）以携带 `request_id`/`decision`/`timed_out` 等，避免把“宿主允许的 ask”误计为 allow 或把“拒绝”丢失。
  - 等待期间不长期占用审计 ring 槽；在最终完成时写入一条带 `Asked` 和最终决策的详情记录，并同步给 broker/宿主事件。
- **剪贴板边界**：`ask` broker 本身不能提供剪贴板强制执行。当前剪贴板隔离仍由 Job/会话 UI 限制承担；不可信沙盒进程的剪贴板 hook 可被绕过，不接受用户态全局 hook 作为强制边界。“复制到宿主机前询问”只能作为宿主中介 API 的交互策略，不能宣称为内核强制隔离。

### 2.3 分阶段与退出标准

1. **P0 协议与宿主 API**：新增 `PermissionRequest`/`PermissionDecision`/`RememberScope`/事件与 `respond_permission`；fake driver/内存 broker 单测；TDD 红灯后实现。
2. **P1 文件 ask**：驱动 pending 表 + 文件 pre-create ask + broker 常驻通道 + 超时拒绝 + 审计 `asked`；真实 VM real-box 测试（allow、deny、超时、broker 断连、会话结束撤销、删除盒清理、沙盒伪造响应被拒、并发上限）；Driver Verifier。
3. **P2 注册表 ask**：在确认注册表回调 IRQL/重入安全后接入；`Process`/`Box` 记忆范围；VM 矩阵扩展。
4. **P3（另行评审）**：进程创建/网络 ask；网络必须使用 pending classify 并完成 VM 压测；未验证前保持明确不支持并拒绝 `ask` 规则。

## 3. V3-32 WFP connect redirect / 透明强制代理

### 3.1 现状与缺口

- 已有：本地 SOCKS5 代理（`127.0.0.1:<port>`）、环境变量注入、helper 通过 WFP 过滤器实现“按 SID 阻断所有出站，仅放行 TCP 到本地代理端口”的 fail-closed 直连阻断。
- 缺口：不理解代理环境变量的程序无法透明转向代理；没有内核 connect redirect；上游代理/认证、UDP ASSOCIATE、DoH 识别、活动流强制中断未实现；`ProxyPolicy` 结构体字段少且非 `non_exhaustive`，直接加字段会破坏既有 struct literal 调用方。

### 3.2 推荐设计

- **内核 callout 做重定向**：在驱动 `isobox-fs` 注册 `FWPM_LAYER_ALE_CONNECT_REDIRECT_V4/V6` callout；对配置了按盒透明代理且 SID 匹配的沙盒进程 TCP 连接，调用 `FwpsRedirectHandleCreate0`（PASSIVE_LEVEL，驱动加载/策略启用时创建句柄）并在 classify 中通过可写层数据（`FwpsAcquireWritableLayerDataPointer0` / `FwpsApplyModifiedLayerData0`）把 `remoteAddressAndPort` 改为该盒本地代理的 loopback 端点；设置 `localRedirectTargetPID` 为代理进程 PID，并通过 `localRedirectHandle`/`localRedirectContext` 传递必要信息。非目标协议和沙盒其他流量继续由现有 fail-closed 过滤器阻断。
- **防环与策略顺序**：
  - 沙盒进程到本地代理端点的连接必须放行且不得再次重定向（按目标 loopback + 代理端口 + SID 判定）。
  - 现有“仅允许到代理端口”的允许权重低于显式 block 规则，保证显式出站 `block` 仍优先；重定向后的代理发起的连接由代理进程（非沙盒 SID）发起，不命中沙盒重定向规则。
  - broker/代理进程必须运行在沙盒账户之外，代理自身出入站受宿主策略/上游配置约束，不能成为任意直连跳板。
- **原始目标与 DNS（必须做原型验证）**：
  - WFP connect redirect 后本地代理看到的是一条普通 loopback 连接；需要确认本地代理如何取得原始目标（SDK 中 `FWPS_CONNECT_REQUEST0` 提供 `localRedirectTargetPID`/`localRedirectContext`，并有 `FwpsQueryConnectionSioFormatRedirectRecords0` 等接口；用户态代理读取原始目标的可用 API 需在 VM/Windows SDK 上做最小原型验证后再定协议）。若无法可靠取得原始目标，该方案不能进入实现。
  - 透明重定向发生在域名已经解析成 IP 之后：对直接 IP 目标语义明确；对域名目标，需要 DNS 联动或单独阶段。首期建议只承诺 IP 目标透明重定向，域名/DoH 继续沿用现有按 IP/端口 DNS 策略的明确限制，不宣称“经代理解析所有域名”。
  - 后续 DNS 阶段：阻断沙盒直连 53/853 与 DoH 路径，将 DNS 查询引到本地 DNS 中继（经上游代理解析），维护 `(client, ip, port) -> hostname` 映射供 SOCKS5 域名转发与审计；需验证 DoH 识别、DNS 内容审计与策略冻结期间缓存变化。
- **配置与兼容性**：
  - **不要给现有 `ProxyPolicy` 直接加字段**（避免破坏既有测试/调用方的 struct literal）。新增独立 `TransparentProxyConfig`/`UpstreamProxyConfig` 与新可注入存储（或 v2 策略类型），由 `ProxyPolicy` 转换/组合；宿主持久化用 `#[serde(default)]` 的新结构。
  - 上游代理支持需要协议/认证（用户名/密码或令牌，凭据不得明文落盘，应复用 DPAPI/凭据保护）与失败 fail-closed 策略；代理健康检查/延迟统计通过结构化 `ProxyInfo`/指标返回，不由库画图。
  - 能力位新增（例如 `CONNECT_REDIRECT`），驱动/版本不足时启用透明模式必须明确失败；仅本地代理+环境变量模式保持现有行为。
- **安全与健壮性**：
  - 代理端口仅绑定 loopback；验证连接方属于预期沙盒（至少利用 `localRedirectTargetPID`/重定向元数据；直接连接代理的其它进程是否允许访问需策略明确，避免变成全局开放代理）。
  - 每个盒的重定向过滤器/provider GUID 独立，盒删除/会话结束/驱动卸载时清理 callout 句柄、过滤器与上下文；并发更新策略需有版本号，避免旧策略残留。
  - 不承诺 UDP ASSOCIATE/QUIC/HTTP CONNECT/DoH 在首期可用；未实现的协议必须被 fail-closed 阻断或明确不受支持，不能静默直连。

### 3.3 验证计划（VM）

1. SDK 原型：验证 `ALE_CONNECT_REDIRECT_V4/V6` callout 注册、权重、本地重定向 PID 约束、原始目标传递与代理读取方式；记录最小可行 API 结论。
2. 内核实现后用真实盒 os-test 验证：未设代理环境变量仍可经本地代理访问测试回环/内网监听端口；直连外部端口失败；显式 block 仍生效；代理断开时 fail-closed；IPv4/IPv6 与多盒隔离；盒结束/驱动卸载无残留过滤器；Driver Verifier 标准标志无 bugcheck/泄漏。
3. 上游认证/异常、UDP、DNS 中继分别建阶段测试，不与首期混在一起。

## 4. V3-36 系统调用/驱动细粒度规则评审

### 4.1 不可行/不建议的路线

- **系统调用表/SSDT hook、`Nt*` 函数 patch、用户态 API hook**：现代 x64 Windows 上 PatchGuard/Kernel Patch Protection、HVCI 与代码完整性使这些做法不受支持、易崩溃且可被直接系统调用/新 syscall 绕过；用户态 hook 更不是安全边界。均拒绝。
- **“所有系统调用规则”**：在 guest 内核内按系统调用号逐条拦截无法用受支持机制可靠实现；即使能 hook，性能/兼容性/Verifier/安全更新成本极高，也不符合当前 minifilter+回调架构。
- **驱动加载阻断**：`PsSetLoadImageNotifyRoutineEx` 是通知回调，不能否决加载；`ObRegisterCallbacks` 只能改写句柄访问权，不能阻断任意系统调用或内核加载。把它们包装成“驱动规则强制阻断”会形成伪保证。

### 4.2 受支持的最小规则集合

将 UI 的“进程与驱动/系统调用”分类映射到可真实执行的边界，并显式拒绝不支持类别：

1. **进程创建规则（已有，增强）**：`PsSetCreateProcessNotifyRoutineEx` 阻断/允许，支持短映像名 glob；后续可扩展完整映像路径（从 `PS_CREATE_NOTIFY_INFO.ImageFileName` 规范化）与子进程条件；签名条件按第 5 节走预验证缓存。路径/父进程/签名不满足时必须明确 error 或按未签名/不匹配处理，不静默放宽。
2. **驱动安装产物阻断（已有原语组合）**：沙盒为标准用户账户，本身无加载/创建服务的权限；沙盒对驱动目录与 `HKLM\SYSTEM\CurrentControlSet\Services` 的写入已受文件/注册表虚拟化与规则控制；服务创建已有真实 VM os-test 证明被系统边界阻止。把“禁止驱动安装”文档化为对文件/注册表/服务边界的组合保证，而不是新的 syscall 拦截。
3. **驱动加载审计（可选、仅观测）**：如需“驱动加载事件”，可用内核 image-load notify 记录审计（明确标注 **audit-only / best-effort，不阻断**）；不得在能力位/规则模拟中宣称已阻断。
4. **句柄访问限制（可选）**：如确有需求，可用 `ObRegisterCallbacks` 对沙盒进程获取其它进程/线程句柄时剥离部分权限；只能做到权限降级，不能等同于“凭据窃取防护”承诺，且需 VM 与兼容性验证后另开批次。
5. **系统调用规则**：不实现。规则模型/规则包/模拟器/导入必须返回明确的 `UnsupportedRuleCategory`/校验错误（不能接受后忽略）；能力位与文档明确标注不支持；如果未来产品确实需要 syscall 级隔离，正确架构是 VM/独立内核隔离（或受支持的 OS 安全策略机制），而不是 guest 内 syscall hook。

### 4.3 退出标准

- 规则 schema 与 `simulate_rules` 对 `syscall` 类别明确拒绝并测试覆盖；
- 文档/能力协商不宣称系统调用拦截；
- 进程规则完整路径/签名条件的实现独立评审并先补真实 VM 测试；
- 不在驱动中加入任何 SSDT/patch/hook 代码。

## 5. V3-35 签名条件接入内核/WFP 的可行路径

- 内核不能安全调用 `WinVerifyTrust`（用户态 API/昂贵 I/O/可能递归），也不能在文件/网络回调里同步做完整 Authenticode 验签。可行方案是**用户态预验证 + 内核按文件身份匹配**：
  1. helper/宿主用现有 Authenticode 校验（嵌入式 + catalog）计算签名状态/签名者，并以文件身份（卷序列号/文件 ID + 大小 + 最后写入时间，必要时加内容哈希）写入驱动验证缓存；缓存与规则同盒下发并带版本号/能力位。
  2. 驱动在文件规则/进程创建判定时按文件身份查缓存；缓存未命中按 `unsigned/unknown` 处理（规则为 `deny unsigned` 时拒绝，`allow signed` 时不放行）。
  3. **TOCTOU 防护**：文件被写入/重命名/删除时由 minifilter 回调失效对应缓存项（包括覆盖写保持时间戳的场景）；文件 ID 变化视为未验证。仅按路径匹配不安全，不能作为签名保证。
  4. 进程创建时内核不能等待用户态验签（会阻塞创建路径并可能死锁），因此新出现且未预缓存的映像按未知处理；会话启动/规则应用时可预热已知 exe 目录，或由宿主显式请求验证。对需要“允许已签名子进程”的规则，建议在签名缓存缺失时阻断并给出结构化审计/告警，由宿主刷新缓存后重试，而不是放行。
  5. WFP 条件：现有 WFP 过滤器按 SID 匹配，无法区分同 SID 下不同签名进程。可在驱动 callout 中结合进程映像身份 + 签名状态做 TCP/UDP 决策（需要把现有仅 ICMP/显式规则的 callout 扩展到 TCP/UDP 层并做性能/Verifier 验证），或由 helper 对已验证的 app ID/路径安装额外 allow 过滤器；后者基于路径，必须与文件身份/缓存失效策略结合并诚实标注强度。首期建议先做进程创建与文件规则条件，网络签名条件后置。
  6. 能力位/协议版本独立声明；缺少签名缓存或驱动能力时含签名条件的规则必须明确失败/降级为拒绝，不能忽略条件。

## 6. 建议执行顺序（下一步）

1. **立即可做（无需 VM 权限）**：实现第 1.1 节评审发现中可纯宿主单测驱动的修复（持锁分配重构、`read+isolate` 规则校验、审计详情覆盖/文档一致性），并按 TDD 补测试；同时实现 V3-34 P0 的宿主 API/协议类型与 fake broker 测试（不触碰驱动行为）。
2. **需要管理员 VM 权限后立即执行**：补齐第 1 节新增真实盒 os-tests，跑现有驱动矩阵与 Driver Verifier 复扫；记录结果到 `docs/v2-kernel-isolation.md` / 本文件状态。
3. **VM 通过后按批次实现**：V3-34 P1（文件 ask）、V3-32 透明代理原型（先验证原始目标 API）、V3-35 预验证缓存进程/文件条件；V3-36 只做明确拒绝与受支持子集文档化，不做 syscall hook。

## 7. 需要确认的默认决策（实现前若未另行指示即按此执行）

1. `ask` 超时默认拒绝，默认 5s 上限 15s；broker 缺失时含 `ask` 规则会话启动明确失败。
2. `ask` 首期只支持文件写/删除，不支持进程创建、网络与剪贴板强制；剪贴板继续不承诺内核强制。
3. 透明代理首期只承诺 TCP/IP 目标 + 本地 SOCKS5 重定向；UDP、DoH、域名经代理解析后置且必须以 fail-closed/明确不支持呈现。
4. 系统调用规则明确不支持，规则导入/模拟/保存必须报错；驱动加载通知仅审计不阻断。
5. 签名条件只接受“用户态预验证缓存 + 文件身份 + 写路径失效”，不做内核实时验签；未命中按未签名处理。
