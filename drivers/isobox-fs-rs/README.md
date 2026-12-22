# isobox-fs-rs (Rust 内核 minifilter)

随主程序强制安装的内核驱动（按评审结论；当前尚未发布签名产物），使用 `windows-drivers-rs` 的 WDM 模式实现，不在根 Cargo workspace 与 CI 中构建。共享的 `no_std` 纯逻辑位于 `../isobox-driver-core/`。

## 已实现

- 以 altitude 为基础注册 minifilter（`FltRegisterFilter` / `FltStartFiltering` / `FltUnregisterFilter`），当前注册 `IRP_MJ_CREATE` 回调。
- 创建控制设备 `\Device\IsoboxControl` / 符号链接 `\DosDevices\IsoboxControl`，SDDL 仅允许 `SYSTEM` 与 `Administrators` 完全访问。
- 处理 IOCTL `0x0022A004`（`SET_BOX_POLICY`）与 `0x0022A008`（`REMOVE_BOX`），载荷与 `crates/isobox/src/driver.rs` 的协议 v2 一致（UTF-16LE、文件/注册表映射列表、strategy 标志）。
- 策略按调用方二进制 SID 匹配；`IRP_MJ_CREATE` pre 回调实现 **deny 策略**：识别写类 create，把策略路径经 `FltGetVolumeFromName`/`FltGetVolumeName` 转为 NT 设备路径，允许盒 profile 与读写映射、拒绝未映射/盒内部/只读映射/系统关键路径的写与删除。
- `virtualize` 策略当前返回 `STATUS_NOT_SUPPORTED`（fail-closed），直到重定向/读合并/枚举/墓碑回调实现。
- `isobox-driver-core` 中的纯逻辑均有宿主机单元测试：
  - `wire`：协议 v2 解析与校验；
  - `sid`：SID 字符串到二进制 SID；
  - `virt`：文件虚拟化路由与 `<box_dir>\virtual\<Drive>\...`、墓碑路径构造；
  - `reg_virt`：P4 注册表路由与 `<virtual_base>\Keys\<HKLM|HKCR>\...`、墓碑路径构造；
  - `icmp`：P5 ICMP CIDR/模式判定；
  - `precreate`：写类 create 分类与 deny 策略路径判定。

## 构建

需要 WDK（含 `km\fltKernel.h` 与 `fltMgr.lib`/`wdmsec.lib`）、MSVC 工具链与 nightly Rust（`rust-toolchain.toml` 固定 nightly）。在 WDK 10.0.28000 + MSVC 14.52 上验证编译：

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

## 测试签名 VM 中的加载步骤（尚未在当前宿主验证）

不要在开发主机加载未签名驱动；在开启测试签名的专用 VM 中，先按 minifilter 实例要求配置服务与 altitude（370000），再加载：

```powershell
bcdedit /set testsigning on   # 管理员；需重启 VM
sc.exe create isobox-fs type= kernel start= demand binPath= C:\isobox-fs.sys
sc.exe start isobox-fs
fltmc filters                 # 应看到 isobox-fs
sc.exe stop isobox-fs
sc.exe delete isobox-fs
```

驱动随主程序强制安装；正式发布前需要正式签名（WHQL/Attestation）。驱动缺失时启用 `virtualization.files` 的策略 fail-closed。

## 待完成

- P2 virtualize 策略的内核回调：写/删重定向、读合并、目录枚举合并、墓碑。
- P4 `CmRegisterCallbackEx` + `STATUS_CALLBACK_BYPASS` 注册表透明重定向回调。
- P5 ICMP WFP callout 驱动与 ICMP echo 归属验证。
- 测试签名 VM 加载/卸载与 Driver Verifier 验证。

旧 C 原型保留在 `../isobox-fs/` 作为参考，待 Rust 驱动在 VM 验证对齐后再决定移除。
