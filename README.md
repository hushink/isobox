# isobox

UI 无关的 Windows 高隔离沙盒库（v1）。思路参考 Sandboxie-Plus，但隔离边界完全建立在 Windows 原生安全机制上：每个沙盒对应一个独立的本地标准用户账户，配合 Job Object、WFP 网络过滤、NTFS ACL 与 DPAPI 凭据保护实现强制隔离。库本身不包含任何 UI，未来界面项目可直接依赖本项目。

## 特性

- **每盒独立账户**：`ibx_<12位hex>` 标准用户账户，随机 32 位密码由 DPAPI（CurrentUser）加密存入盒元数据；盒内 profile 目录随盒存储、可快照/回滚。
- **会话**：`CreateProcessWithLogonW(LOGON_WITH_PROFILE)` 启动；Job Object 托管整棵进程树（kill-on-close、内存/CPU/进程数限制、UI 限制默认阻断剪贴板读写与跨进程窗口句柄）；每盒同时仅允许一个活动会话（OS 文件锁）；宿主环境仅按白名单透传系统级变量，沙盒身份/家目录变量指向盒账户与盒 profile，策略 `env` 可覆盖。
- **文件映射**：显式只读/读写映射（按账户授 ACL；只读映射用显式 DENY 保证不可写）；支持"自动只读映射 exe 所在目录"；已授予映射记录在 `grants.json`，下次会话与删盒时差量回收。
- **注册表映射**：显式 `HKLM` 键只读/读写映射（按沙盒账户 SID 修改键 DACL；只读在组/继承权限可写时加显式 DENY 覆盖；授权记录在 `registry_grants.json`，下次会话差量回收，删盒时回收）。
- **网络策略**：出站默认放行、`deny-all`、IPv4/IPv6 CIDR 与精确域名白名单（域名在应用策略/会话启动时解析为 A/AAAA 地址并落实为 WFP `ALE_AUTH_CONNECT` 按账户 SID 过滤；解析失败 fail-closed，需重新应用以刷新 IP）。入站通过 `network.inbound` 配置：默认 `allow-all`，支持 `deny-all` 与 IPv4/IPv6 CIDR 白名单（按远端地址在 `ALE_AUTH_RECV_ACCEPT` 过滤沙盒监听进程的连接）。ICMP echo 出站由 v2 内核驱动 WFP callout 按沙盒 SID 与同一策略（含解析后的域名 IP）过滤，支持 `deny-all`/CIDR 白名单/`allow-all`（IPv4 与 IPv6）；驱动不可用时保留 v1 行为（TCP/UDP 过滤生效、ICMP 不拦截）并通过 helper 响应告警与 `PolicyWarning` 事件明确报告降级。
- **快照与导出**：命名快照 / 恢复 / 重置 / 导出到显式宿主路径；不跟随 reparse point（Windows profile 遗留 junction 安全跳过）；恢复先复制到 staging 并保留原 profile DACL 后再原子交换，失败保留现有数据；元数据/策略/授权记录原子写；创建/删除/恢复/重置要求无活动会话，导出支持会话运行中执行（逐级句柄校验最终路径仍在盒 profile 内）。
- **事件流**：内存多订阅者事件（序列号 + 时间戳）：盒/快照生命周期、会话、进程 spawn/exit、策略变更、策略降级告警（`PolicyWarning`）。
- **提权辅助程序**：`isobox-helper.exe` 以 UAC 按需启动，固定命令集，命名管道 + nonce + 同用户调用方校验；拒绝从当前普通用户可写路径提权；高层操作通过 `Batch` 合并为单次提权调用（建盒/起会话/删盒/策略应用各一次 UAC，建盒失败也在同一次调用内回滚）。
- **C ABI**：`crates/isobox/include/isobox.h` + `src/c_abi.rs`（产出 `isobox.dll` 导入库与静态库）；opaque handle、UTF-8 C 字符串、TOML 策略入参、JSON 结果/事件出参、错误字符串出参（`isobox_string_free` 释放）；覆盖开盒/盒 CRUD/策略/快照/重置/导出/会话控制/事件订阅轮询；FFI 边界捕获 panic。

## 仓库结构

```
crates/isobox/          主库（lib）+ src/bin/isobox-helper.rs
  include/isobox.h      C ABI 头文件
  src/c_abi.rs          C ABI 导出（opaque handle、JSON/TOML 编组）
  src/policy.rs         策略模型（TOML 序列化、校验）
  src/mapping.rs        映射校验与有效映射计算
  src/registry.rs       注册表映射键校验与去重
  src/store.rs          盒定义/凭据/映射授权记录持久化
  src/api.rs            Isobox 门面编排
  src/snapshot.rs       快照/恢复/重置/导出
  src/event.rs          事件模型与 EventHub
  src/helper.rs         helper 协议与 HelperClient trait
  src/elevated_helper.rs 真实 UAC 提权客户端
  src/helper_ops.rs     特权操作（账户/ACL/WFP/删除/引导登录迁移 profile）
  src/platform/         Windows 原语（加密/DPAPI、命名管道、Job、会话、环境块、进程）
docs/design.md          设计共识
```

## 构建与测试

```powershell
cargo build --workspace                     # 产出 isobox.dll/.dll.lib/.lib 与 isobox-helper.exe
cargo test -p isobox                        # 纯逻辑单元测试（无需管理员）
```

真实 OS 集成测试需要管理员终端（会创建并清理真实账户/目录，非管理员直接报错不跳过）：

```powershell
cargo test -p isobox --features os-tests --test os_tests -- --test-threads=1
```

交互式 UAC 提权冒烟（手动，可选）：把 `isobox-helper.exe` 放到仅管理员可写目录（如 `C:\Program Files\isobox-smoke\`），在**非提权**终端运行：

```powershell
$env:ISOBOX_HELPER = 'C:\Program Files\isobox-smoke\isobox-helper.exe'
cargo run -p isobox --example elevate_smoke
```

## 快速使用

```rust
use isobox::{Isobox, Policy, StartSpec};

fn main() -> Result<(), isobox::IsoboxError> {
    // 生产：helper 位于宿主 exe 同级目录或 ISOBOX_HELPER 指定路径，
    // 且该路径必须对当前普通用户不可写（如 Program Files）。
    let api = Isobox::new(r"D:\sandboxes")?; // 或 Isobox::open_default()（%LOCALAPPDATA%\isobox）
    let events = api.subscribe();

    let rec = api.create_box("浏览器沙盒", &Policy::default())?;
    let session = api.start_session(
        &rec.id,
        &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
    )?;
    session.wait();

    api.create_snapshot(&rec.id, "clean")?;
    api.export(&rec.id, std::path::Path::new("Documents"), std::path::Path::new(r"D:\out"))?;
    api.delete_box(&rec.id)?;
    let _ = events;
    Ok(())
}
```

部署要求：`isobox-helper.exe` 需与宿主可执行文件放在同一目录（或通过 `ISOBOX_HELPER` 指定绝对路径）。库在提权前会校验 helper 文件及其目录不可被当前普通用户写入，否则拒绝启动提权。

## v1 范围与限制

- 仅 Windows（开发验证于 Windows 11 x64；目标 Win10 1809+ x64）。
- GUI 程序直接显示在当前交互桌面；同桌面下无法阻断截屏（文档告知）。
- WFP 网络策略按沙盒账户 SID 过滤出站套接字流量（TCP/UDP 等），入站按远端地址在 `ALE_AUTH_RECV_ACCEPT` 过滤沙盒监听进程。ICMP 查询请求（v4 echo/router solicitation/timestamp/information/address mask，v6 echo/node information query）由 v2 内核驱动在 `FWPM_LAYER_OUTBOUND_TRANSPORT_V4/V6` 的 WFP callout 按 SID 与同一出站策略过滤（v4/v6 `deny-all`、CIDR/域名白名单、`allow-all`；回环同样适用；错误/应答/ND 放行，标准沙盒 raw ICMP 发送由 OS 拒绝）；限制：驱动加载时预热已有进程 PID->SID 缓存并由进程创建/退出回调维护，入站 ICMP 与非 echo ICMP 不在过滤承诺内；驱动不可用时保留 v1 行为（TCP/UDP 过滤继续生效、ICMP 不拦截）并发布 `PolicyWarning` 事件/helper warning。
- 注册表显式映射仅支持 `HKLM`/`HKEY_LOCAL_MACHINE` 键的 ACL 授权（不支持 HKCU，沙盒内属于沙盒账户自己的 hive）；未映射键仍遵循系统默认 ACL（例如 `HKLM\SOFTWARE` 下 Users 默认只读）。映射在每次会话启动时按冻结策略落实/回收。v2 评审已确认：注册表透明重定向为必做项（按 `docs/v2-kernel-isolation.md` P4 实现）。
- 内核驱动（v2）随主程序强制安装（评审确认），Rust 版 minifilter 位于 `drivers/isobox-fs-rs/`（共享 `no_std` 核心 `drivers/isobox-driver-core/`；已实现控制设备/策略表/协议 v2 解析/deny pre-create 回调，并已在 Hyper-V Windows 10 19044 测试签名 VM 中验证 deny 策略与 virtualize 写重定向/读回退/删除墓碑/虚拟父目录/完整目录枚举合并（虚拟+宿主合并、墓碑与通配符过滤、single-entry 跨查询）、文件与目录 rename（宿主 copy-up 合并虚拟覆盖/墓碑、保留重建文件与目录、源墓碑、虚拟目录目标、`SL_OPEN_TARGET_DIRECTORY`）、目录删除墓碑/祖先隐藏与删除后重建/替换冲突/失败 rename 回滚边界语义、未提交 DELETE 打开关闭回滚与窗口期宿主视图回退（读取/目录枚举回退，窗口期写入先 copy-up 宿主内容基线）、打开写入/ADS copy-up 与时间戳保留、稀疏文件虚拟化及宿主稀疏文件 copy-up 属性/空洞未分配布局保留、非盒卷（临时 VHD Q:）宿主路径虚拟化/删除/rename copy-up 合并及跨卷 rename 目标父目录重定向、多盒并发虚拟写隔离压力测试、多盒并发注册表虚拟化隔离测试、虚拟文件 oplock Level 2 与 Level 1/Batch/Filter + break ack 验证、宿主 HIDDEN/SYSTEM 属性与 DACL copy-up 保留验证、长路径/穿越/200 轮 soak 性能基线、多盒 ICMP 并发策略更新隔离/压力与 Windows Firewall 第三方 WFP 共存、内存映射写入虚拟化、junction 写入虚拟化与硬链接 profile 白名单/宿主拒绝边界、TxF 事务创建 fail-closed、目录墓碑改为隐藏 ADS 流标记避免宿主同名文件误判（2026-12-22），且在 Driver Verifier Standard Flags 下重跑通过无 bugcheck（含 rename/目录删除新增路径与 name provider 回调；2026-12-23 全量矩阵复扫注册表/ICMP 与 29 项 os-test，覆盖 DACL copy-up、长路径/穿越/soak、非 echo ICMP、多盒压力与防火墙共存，load 32 / unload 32 无 bugcheck）；helper 自动安装/启动/卸载驱动（同级 `isobox-fs.sys` 路径校验、SCM 服务配置、`0x0022A010` 版本握手，运行中镜像不一致拒绝静默升级），启用虚拟化时创建 `<box_dir>\virtual` 并授予沙盒账户继承 ACL，真实盒 os-test 已在 VM 通过（虚拟写/读回退/删除墓碑/宿主不变/删盒清理、rename/目录删除）；P4 注册表透明虚拟化已通过 VM 测试矩阵（虚拟存储位于沙盒 HKCU `\Software\IsoboxVirtual`，支持创建/打开重定向、读写/枚举合并、`RegQueryInfoKey`/`KEY_CACHED_INFORMATION` 合并计数、`NtQueryKey` 键名查询返回宿主原生路径及 class 0/1 基本/节点信息、class 5–9 标志/虚拟化/句柄标签/信任/层信息合并、`QueryMultipleValueKey` 合并读取、`RegRenameKey` 宿主子树 copy-up/墓碑/冲突处理、虚拟键独立安全描述符、事务 fail-closed 与 hive load/save/restore/replace/unload fail-closed、键/值墓碑、显式映射优先、HKCU 直通与 `REMOVE_BOX` 恢复）及 Driver Verifier（load 2 / unload 2 无 bugcheck；load/save 等加固待续）；P5 ICMP WFP callout 已实现并通过 VM 测试矩阵（IPv4/IPv6 deny-all/allow-list/allow-all/REMOVE_BOX/宿主不受影响）、真实盒 os-test（helper 下发策略与域名解析、TCP/UDP 回归、无驱动降级告警）及 Driver Verifier（含卸载/重载，load 2 / unload 2 无 bugcheck）；旧 C 原型 `drivers/isobox-fs/` 保留参考）；策略 `[virtualization] files = true` 已接入 helper/驱动控制协议（`\\.\IsoboxControl` IOCTL v2），`strategy` 默认 `virtualize`（可选 `deny`），驱动缺失时启用策略使会话启动明确失败（fail-closed）。
- 不透明重定向（文件系统/注册表虚拟化）、Windows 服务/驱动沙盒、磁盘配额等为 v2 方向，详见 [docs/design.md](docs/design.md) 与 [docs/v2-kernel-isolation.md](docs/v2-kernel-isolation.md)。
- 已实现且经管理员 os-tests 验证：账户 provision/删除与清理、profile 盒内迁移（含跨卷根目录）、读写/只读映射与 ACL 回收（含宿主私有目录显式映射及读写/只读切换）、显式 HKLM 注册表映射（读写/只读切换、覆盖组写权限的只读拒绝、去映射回收与删盒回收）、自动只读映射 exe 目录（私有宿主目录可读、只读强制、下次会话差量回收 ACL）、策略 env 注入、沙盒身份环境变量（USERNAME/HOME/LOGONSERVER 指向盒账户与盒 profile）、WFP IPv4/IPv6 回环探测（TCP 与 UDP；allow-all / deny-all / CIDR 白名单 / 域名白名单 / 恢复 allow-all）、入站过滤（默认 allow-all / deny-all / 含与不含回环的 CIDR 白名单，宿主连入沙盒监听端口）、ICMP echo 策略（驱动在 VM 下 IPv4/IPv6 deny-all / CIDR 白名单 / allow-all / 域名解析、TCP/UDP 回归与无驱动降级告警；宿主进程不受影响）、多盒网络策略互不影响且删盒只清自身规则、文件虚拟化 rename（宿主文件/目录递归 copy-up、源墓碑、虚拟文件与虚拟目录内 rename）与目录删除（目录墓碑、祖先隐藏、空/非空目录删除语义）、helper 驱动安装/版本校验/卸载、会话级内存限制与剪贴板 UI 限制、活动会话策略冻结（运行中 `save_policy` 仅持久化、下次会话生效）、快照恢复（含恢复后 profile ACL 仍可用于新会话）、真实 profile 快照/恢复/导出/删除闭环、会话运行中导出、盒内 junction 快照拒绝与重置安全清理、`StartSpec.cwd` 工作目录、重置后重新登录（profile 重新播种且 ProfileList 保持不变）、并发盒与进程树事件（含子进程 ppid 父子关系）、宿主进程崩溃后 Job kill-on-close 终止沙盒进程树、`max_processes` 限制、Job UI 句柄限制阻断跨进程窗口标题访问、`LaunchMode::Elevate`（`ShellExecuteEx runas`）路径；真实 UAC 提权路径已在受保护 Program Files helper 下由非提权宿主手工验证完整建盒/起会话/删盒（每次高层操作一次批量 helper 调用），`examples/elevate_smoke.rs` 保留单命令冒烟；C ABI（头文件 `include/isobox.h`，DLL 导出符号、JSON/TOML 编组、错误与超时语义、快照/导出及真实建盒-会话-事件-删盒闭环）已由单元测试与管理员 os-tests 验证；沙盒标准用户无法创建 Windows 服务由管理员 os-test 验证；v2 虚拟化策略/驱动线协议与 fail-closed 降级路径由单元测试（fake driver）验证，真实内核驱动待 WDK/VM。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。
