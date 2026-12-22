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

## VM 验证结果（2026-12-22）

已在 Hyper-V Gen2 VM（Windows 10 Enterprise Evaluation 10.0.19044 x64）中完成运行时验证：开启 testsigning、关闭 Secure Boot，使用自签名测试证书（安装到 `LocalMachine\Root` 与 `TrustedPublisher`）签名驱动，以 `type= filesys` 服务加载，注册 minifilter 实例（`DefaultInstance` + `Altitude = 370000` + `Flags = 0`），`fltmc filters` 显示 `isobox-fs` altitude `370000`、3 个实例。

运行时测试全部通过：

- 畸形 `SET_BOX_POLICY` 拒绝（`ERROR_INVALID_PARAMETER`）、未知 IOCTL 拒绝、`virtualize` 策略拒绝（`ERROR_NOT_SUPPORTED`，保持 fail-closed）。
- deny 策略（`files` + `deny_writes`）针对沙盒标准用户：
  - 盒 profile 写入/删除允许；
  - 盒内部 `policy.toml` 写入/新建/删除拒绝（`ERROR_ACCESS_DENIED`）；
  - 读写映射写入/删除允许；只读映射写入/删除拒绝；
  - 未映射路径写入/删除拒绝，未映射已有文件读取允许；
  - 沙盒用户打开 `\\.\IsoboxControl` 被拒绝。
- `REMOVE_BOX` 后未映射路径与盒内部路径写入/删除恢复允许；重复移除不存在的盒返回成功；策略移除后控制设备仍只允许管理员访问。
- `sc stop isobox-fs` 成功卸载并从 `fltmc filters` 消失，`sc start` 可重新加载。
- 测试账号、用户目录、测试目录、服务、驱动文件与测试证书均已清理；VM 保留 testsigning 开启与 Secure Boot 关闭状态以便后续驱动测试，并保留 `before-isobox-driver-test` 检查点。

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

- P2 virtualize 策略的内核回调：写/删重定向、读合并、目录枚举合并、墓碑。
- P4 `CmRegisterCallbackEx` + `STATUS_CALLBACK_BYPASS` 注册表透明重定向回调。
- P5 ICMP WFP callout 驱动与 ICMP echo 归属验证。
- Driver Verifier 与并发/压力测试。

旧 C 原型保留在 `../isobox-fs/` 作为参考，待 Rust 驱动功能对齐后再决定移除。
