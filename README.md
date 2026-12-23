# isobox

isobox 是一个 UI 无关的 Windows 高隔离沙盒库，面向需要把不可信程序运行在受控环境中的桌面应用与系统开发者，通过独立沙盒账户、Job Object、WFP 网络策略和 Rust 内核 minifilter 驱动实现进程、文件、注册表与 ICMP 隔离。

从源码构建主工作区和签名驱动，把 `isobox-helper.exe` 与签名后的 `isobox-fs.sys` 放进同一个仅管理员可写的目录，然后在策略中启用 `[virtualization] files = true`。首次以该策略启动会话（或显式调用 `Isobox::ensure_driver()`）时，helper 会自动确保驱动已安装、运行并通过版本握手。

## 特性

- **按盒隔离的身份与进程树**：每个沙盒对应独立本地标准用户账户（`ibx_` 加 12 位小写十六进制），随机密码经 DPAPI 保护；会话通过 `CreateProcessWithLogonW` 启动并由 Job Object 托管整棵进程树，支持内存、CPU 速率、进程数限制与剪贴板/窗口句柄限制，每盒同时只允许一个活动会话。
- **不透明文件与注册表虚拟化**：启用 `virtualization.files` 后，未显式映射的文件写入/删除重定向到盒内 `<box_dir>\virtual`，注册表写入/删除重定向到沙盒账户 HKCU 下的 `\Software\IsoboxVirtual`；读与枚举按虚拟层优先并回退宿主，宿主文件与注册表保持不变。copy-up 保留文件内容、时间戳、基本属性和 DACL（注入沙盒账户访问 ACE），稀疏文件保留空洞；可用 `strategy` 改为 `deny` 直接拒绝未映射写/删。
- **按沙盒 SID 的网络与 ICMP 策略**：WFP 按沙盒账户 SID 过滤出站/入站 TCP/UDP（`allow-all`、`deny-all`、IPv4/IPv6 CIDR 与精确域名白名单）；内核驱动在出站传输层过滤策略约束的 ICMP 查询报文，与 TCP/UDP 使用同一份网络策略。
- **快照、导出与事件流**：支持命名快照、恢复、重置以及导出到宿主目录（导出可在会话运行中执行）；内存事件流覆盖盒/快照生命周期、会话、进程退出、策略变更与策略降级告警（`PolicyWarning`）。
- **提权 helper 与 C ABI**：`isobox-helper.exe` 按需通过 UAC 提权，固定命令集经命名管道执行并把一次高层操作合并为一次提权；`crates/isobox` 同时产出 Rust 库、C ABI 共享库/静态库和 `isobox.h` 头文件。

## 项目结构

| 路径 | 作用 |
| --- | --- |
| `crates/isobox/` | 主库、`isobox-helper.exe`、C ABI（`include/isobox.h`）、示例与测试 |
| `drivers/isobox-fs-rs/` | Rust WDM minifilter 驱动与构建脚本 `build.ps1` |
| `drivers/isobox-driver-core/` | 驱动共享的 `no_std` 协议、路径路由、策略与 ICMP 判定核心 |
| `drivers/isobox-fs/` | 旧 C 原型，仅作参考 |
| `docs/` | 设计共识与 v2 内核隔离评审文档 |
| `.github/workflows/ci.yml` | 宿主机格式、Clippy 与单元测试 CI |
| `.github/workflows/driver-ci.yml` | 驱动 CI：WDK/LLVM 构建、测试、测试签名与 tag 签名发布（见 `docs/driver-ci-signing.md`） |

## 环境要求

- **操作系统**：Windows 10 1809+ x64 或 Windows 11 x64；不支持非 Windows 平台。
- **主工作区**：Rust 1.95+（edition 2024）。
- **驱动构建**：已安装 WDK（包含 `km\fltKernel.h`、`fltMgr.lib`、`wdmsec.lib`、`fwpkclnt.lib`）、MSVC x64 工具链、LibClang（`bindgen` 需要，例如 LLVM 或 Visual Studio 的 Clang 组件，并设置好 `LIBCLANG_PATH`）、nightly Rust（`drivers/isobox-fs-rs/rust-toolchain.toml` 固定为 `nightly`）和 PowerShell 7（`pwsh`）。
- **驱动签名**：需要 Windows SDK 的 `signtool.exe`。测试签名仅用于开启测试签名的隔离 VM；生产环境需要使用受信任的内核代码签名证书。
- **运行权限**：安装驱动、创建账户、修改 ACL 与 WFP 规则需要本机管理员权限，由 helper 通过 UAC 按需获取。

## 构建主工作区

`drivers/` 被排除在根 Cargo workspace 之外，因此主库与驱动分开构建。在仓库根目录执行：

```powershell
cargo build --workspace --release
```

产物位于 `target\release\`：

| 产物 | 用途 |
| --- | --- |
| `isobox.dll` | C ABI 动态库 |
| `isobox.dll.lib` | `isobox.dll` 的导入库 |
| `isobox.lib` | C ABI 静态库 |
| `isobox-helper.exe` | 提权辅助程序，需与签名后的 `isobox-fs.sys` 一起部署 |

Rust 宿主也可以直接通过 path 依赖使用 `rlib`：

```toml
[dependencies]
isobox = { path = "path/to/isobox/crates/isobox" }
```

## 编译并签名驱动

### 编译

需要已安装 WDK。在仓库根目录执行：

```powershell
pwsh -NoProfile -File drivers/isobox-fs-rs/build.ps1 -Configuration Release
```

构建产物为 `drivers\isobox-fs-rs\build\isobox-fs.sys`。脚本会查找 `C:\Program Files (x86)\Windows Kits\10\Include` 下最新包含 `km\fltKernel.h` 的 WDK 版本，在 `target\wdk-compat` 下建立兼容头文件/库目录并设置 `WDKContentRoot`，随后在该驱动目录运行 `cargo build --release`，再把生成的 `isobox_fs.dll` 复制为 `build\isobox-fs.sys`。加 `-Configuration Debug` 可构建 Debug 版本，输出位置不变。

驱动使用独立的 nightly 工具链且不纳入根 workspace；`.github/workflows/driver-ci.yml` 在 `windows-latest` 上使用 LLVM 17.0.6、WDK 10.0.26100 与 nightly Rust 构建驱动并运行共享核心测试，支持测试签名 artifact 与 tag 签名发布（详见 `docs/driver-ci-signing.md`）。本地共享的纯逻辑核心测试在宿主机运行：

```powershell
Push-Location drivers/isobox-fs-rs
cargo test --manifest-path ..\isobox-driver-core\Cargo.toml
Pop-Location
```

### 签名

生产环境必须使用受 Windows 信任的内核代码签名证书签名；当前仓库不包含正式签名证书、签名后的驱动二进制或安装器。CI 中通过 `.github/workflows/driver-ci.yml` 使用 GitHub Secrets 中的 PFX 自动完成测试签名 artifact 与 tag 发布（`v*-test` 测试签名 prerelease、`v*` 正式发布需通过 `signtool verify /kp`）；密钥配置、流程与 Microsoft Attestation/WHQL 限制见 `docs/driver-ci-signing.md`。测试签名仅用于隔离的测试 VM：

1. 在测试 VM 中开启测试签名并重启（Hyper-V Gen2 需先关闭 Secure Boot）：

   ```powershell
   bcdedit /set testsigning on
   ```

2. 用测试证书签名驱动：

   ```powershell
   signtool.exe sign /fd sha256 /f <测试证书.pfx> /p <测试证书密码> drivers\isobox-fs-rs\build\isobox-fs.sys
   ```

3. 在测试 VM 的管理员终端中，把测试证书导入 `LocalMachine\Root` 与 `LocalMachine\TrustedPublisher`，使 Windows 内核加载器信任该签名：

   ```powershell
   Import-Certificate -FilePath <测试证书.cer> -CertStoreLocation Cert:\LocalMachine\Root
   certutil.exe -addstore -f TrustedPublisher <测试证书.cer>
   ```

如果还没有测试证书，可以在隔离 VM 中生成一个 Code Signing 证书：

```powershell
$password = ConvertTo-SecureString 'change-me' -AsPlainText -Force
$cert = New-SelfSignedCertificate -Type CodeSigningCert -KeyExportPolicy Exportable -Subject 'CN=IsoboxTestDriver' -CertStoreLocation Cert:\CurrentUser\My
Export-PfxCertificate -Cert $cert -FilePath C:\isobox-test.pfx -Password $password
Export-Certificate -Cert $cert -FilePath C:\isobox-test.cer
```

不要把测试签名驱动加载到开发主机或生产机器；Windows 只会在启用测试签名的测试环境中接受这类签名。

## 与 isobox 配合部署

### 组件关系

- `isobox-helper.exe`：由宿主库通过 UAC 按需启动，每次只执行一个固定命令或 `Batch`，无常驻服务。它负责账户、ACL、WFP 和内核驱动的安装/卸载。
- `isobox-fs.sys`：必须与 `isobox-helper.exe` 位于同一目录。helper 从自身所在目录读取该文件作为驱动源，校验它是非重解析点的普通文件，且路径不可被普通用户写入，然后通过 SCM 安装并启动。
- 宿主库（Rust `Isobox` 或 C ABI）：通过命名管道调用 helper；启用文件虚拟化时，helper 再通过驱动控制设备 `\\.\IsoboxControl` 下发按沙盒 SID 匹配的策略。

```text
宿主应用（isobox / C ABI）
  │  UAC 按需启动 + 命名管道
  ▼
isobox-helper.exe（管理员）
  │  同级 isobox-fs.sys → SCM 安装/启动 → 版本握手
  ▼
isobox-fs.sys（\\.\IsoboxControl）
  └─ 文件/注册表虚拟化策略 + ICMP 出站策略（按 SID）
```

### 部署目录与 helper 定位

把 helper 和已签名的驱动放入同一个仅管理员可写的目录，例如：

```powershell
# 管理员 PowerShell；示例目录为 C:\Program Files\isobox
New-Item -ItemType Directory -Force 'C:\Program Files\isobox'
Copy-Item target\release\isobox-helper.exe 'C:\Program Files\isobox\'
Copy-Item drivers\isobox-fs-rs\build\isobox-fs.sys 'C:\Program Files\isobox\'
```

宿主应用查找 helper 的规则如下：

1. 如果设置了环境变量 `ISOBOX_HELPER`，使用该绝对路径（非绝对路径会被拒绝）。
2. 否则使用宿主可执行文件同级的 `isobox-helper.exe`。

helper 文件及其父目录如果当前普通用户可写，库会拒绝提权并报错。开发时宿主编译产物位于 `target\debug`（普通用户可写）时，请把 helper 和驱动部署到受保护目录，并设置 `ISOBOX_HELPER` 指向该 helper：

```powershell
$env:ISOBOX_HELPER = 'C:\Program Files\isobox\isobox-helper.exe'
```

### 安装、升级与卸载驱动

推荐由 isobox 通过 helper 自动管理驱动：

- **安装/启动**：调用 `Isobox::ensure_driver()` 会显式校验同级 `isobox-fs.sys`、安装或更新服务并做版本握手；首次以 `virtualization.files = true` 的策略调用 `start_session` 时，helper 也会先查询已加载驱动的协议版本，若不可用则从同级 `isobox-fs.sys` 自动安装。
- **服务配置**：helper 注册并校验 `isobox-fs` 服务（文件系统驱动、按需启动、`FSFilter Activity Monitor` 组、依赖 `FltMgr`、实例 `Altitude = 370000`），把镜像复制到 `%SystemRoot%\System32\drivers\isobox-fs.sys`，启动后通过 `\\.\IsoboxControl` 做版本握手（文件/注册表虚拟化协议 v2、ICMP 协议 v1）。
- **升级**：驱动服务运行中且磁盘镜像与 helper 同级源文件不一致时，helper 拒绝静默覆盖并要求先停止旧驱动；升级后再次安装即可。
- **卸载**：调用 `Isobox::uninstall_driver()`，helper 停止并删除 `isobox-fs` 服务及 `%SystemRoot%\System32\drivers\isobox-fs.sys`。

C ABI 没有单独的驱动安装/卸载函数；使用包含 `[virtualization] files = true` 的 TOML 策略创建盒后，首次 `isobox_start_session` 会在 helper 内自动确保驱动已安装并运行。

### 策略如何下发到驱动

调用 `start_session` 时，策略在同一会话生命周期内冻结，helper 在一次提权调用内完成：

1. 按有效文件映射和注册表映射设置/回收 ACL；
2. 应用 WFP 网络规则（TCP/UDP 及可用的 ICMP 策略）；
3. 若启用 `virtualization.files`，确认驱动运行，创建 `<box_dir>\virtual` 并只向沙盒账户授予继承访问权限，再把沙盒 SID、盒目录、profile、文件/注册表映射和 `strategy` 通过驱动控制设备下发。

驱动按进程主令牌 SID 匹配这些策略。显式读写映射和盒 profile 保持直通，只读映射与盒内部文件拒绝写入；未映射的写入/删除按 `strategy` 虚拟化到盒内或直接拒绝。删除沙盒时，helper 回收映射 ACL 与 WFP 规则，并向驱动发送 `REMOVE_BOX` 清除该盒策略，随后删除盒目录和沙盒账户。

### 驱动不可用时的行为

| 情况 | 行为 |
| --- | --- |
| `virtualization.files = true`，但驱动缺失、安装失败或版本不匹配 | `start_session` 失败关闭，不启动沙盒进程 |
| 未启用文件虚拟化，且网络策略要求限制 ICMP，但驱动不可用 | 保留 WFP TCP/UDP 过滤，helper 返回降级警告并发布 `PolicyWarning` 事件 |
| 驱动拒绝请求或协议版本不匹配 | 策略应用失败 |
| helper 同级驱动源缺失、是重解析点/非普通文件，或路径可被普通用户写入 | 安装被拒绝并返回诊断信息 |
| 驱动未签名或证书不被当前系统信任 | SCM 启动服务失败，安装返回错误 |

### 手动装载驱动（仅驱动调试）

不经过 helper、直接验证驱动时，可在开启了测试签名的专用 VM 管理员终端执行：

```powershell
Copy-Item .\isobox-fs.sys "$env:SystemRoot\System32\drivers\isobox-fs.sys"
sc.exe create isobox-fs type= filesys start= demand binPath= "\SystemRoot\System32\drivers\isobox-fs.sys"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs" /v DependOnService /t REG_MULTI_SZ /d FltMgr /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs" /v Group /t REG_SZ /d "FSFilter Activity Monitor" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances" /v DefaultInstance /t REG_SZ /d "isobox-fs Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances\isobox-fs Instance" /v Altitude /t REG_SZ /d "370000" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\isobox-fs\Instances\isobox-fs Instance" /v Flags /t REG_DWORD /d 0 /f
sc.exe start isobox-fs
fltmc filters
```

停止并清理手动安装的驱动：

```powershell
sc.exe stop isobox-fs
sc.exe delete isobox-fs
Remove-Item "$env:SystemRoot\System32\drivers\isobox-fs.sys"
```

## 快速开始

以下 Rust 示例在已部署 helper 与签名驱动的环境中运行。宿主可执行文件需要从受保护目录运行，或在启动前设置 `ISOBOX_HELPER` 指向受保护目录中的 helper。

```rust
use isobox::{Isobox, Policy, StartSpec, VirtualizationPolicy, WriteStrategy};

fn main() -> Result<(), isobox::IsoboxError> {
    let api = Isobox::new(r"C:\isobox-sandboxes")?;
    let events = api.subscribe();

    // 显式安装/启动/校验驱动；省略时，首次以 files = true 启动会话也会自动完成。
    api.ensure_driver()?;

    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("Demo", &policy)?;
    println!("box: {}", rec.id);

    if let Ok(event) = events.try_recv() {
        println!("event: {:?}", event);
    }

    let session = api.start_session(
        &rec.id,
        &StartSpec::new(r"C:\Windows\System32\notepad.exe"),
    )?;
    println!("session pid: {}", session.pid());
    session.wait();

    api.create_snapshot(&rec.id, "clean")?;
    api.delete_box(&rec.id)?;
    Ok(())
}
```

成功时会先打印盒 ID，例如 `box: ibx_0123456789ab`，随后是事件和会话 PID，例如 `session pid: 12345`。`Isobox::open_default()` 使用 `%LOCALAPPDATA%\isobox` 作为盒存储根目录。

## 策略配置

策略可以用 Rust 的 `Policy` 构造，也可以直接以 TOML 传给 C ABI。一个启用虚拟化、显式映射和网络白名单的示例：

```toml
auto_read_only_exe_dir = true

[virtualization]
files = true
strategy = "virtualize"

[network]
mode = "allow-list"
cidrs = ["127.0.0.1/32"]
domains = ["example.com"]

[network.inbound]
mode = "deny-all"

[[mappings]]
host_path = 'C:\Shared\ReadOnly'
access = "read-only"

[[registry_mappings]]
key = 'HKLM\SOFTWARE\Vendor\App'
access = "read-write"
```

主要配置项与默认值：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `mappings` | `[]` | 显式宿主路径映射，数组项为 `host_path` 与 `access`（`read-only`/`read-write`） |
| `registry_mappings` | `[]` | 显式 `HKLM` 键映射，数组项为 `key` 与 `access` |
| `auto_read_only_exe_dir` | `true` | 自动把被启动可执行文件所在目录作为只读映射 |
| `virtualization.files` | `false` | 启用内核驱动文件与注册表透明虚拟化 |
| `virtualization.strategy` | `"virtualize"` | `"virtualize"` 重定向未映射写/删；`"deny"` 拒绝未映射写/删 |
| `network.mode` | `"allow-all"` | 出站模式：`"allow-all"`、`"deny-all"`、`"allow-list"` |
| `network.cidrs` / `network.domains` | `[]` | 仅用于出站 `allow-list`；域名在应用策略时解析为 A/AAAA 地址，解析失败则整体失败 |
| `network.inbound.mode` / `network.inbound.cidrs` | `"allow-all"` / `[]` | 入站 TCP/UDP 连接按远端 CIDR 过滤，不支持域名 |
| `limits.memory_bytes` / `cpu_rate_percent` / `max_processes` | 未设置 | Job 资源限制；内存和进程数须大于 0，CPU 速率范围为 1–100 |
| `env` | `{}` | 覆盖或追加注入沙盒的环境变量 |
| `ui_restrictions.block_clipboard_read` / `block_clipboard_write` / `block_handles` | `true` | Job UI 限制，可逐项关闭 |

会话启动时会冻结当前策略，运行中调用 `save_policy` 只持久化修改，新策略在下一次启动会话时生效。显式文件/注册表映射遵循只读写拒绝、读写直通的语义；虚拟化策略不会改变显式映射的优先级。

## C ABI 与事件

C 宿主使用 `crates/isobox/include/isobox.h`，链接 `isobox.dll.lib`（动态库）或 `isobox.lib`（静态库），helper 定位规则与 Rust 库相同。运行时需要部署 `isobox-helper.exe` 与签名后的 `isobox-fs.sys`；使用动态库时同时部署 `isobox.dll`。所有字符串为 UTF-8，策略以 TOML 字符串传入，结果与事件以 JSON 返回，返回的字符串用 `isobox_string_free` 释放。

Rust 侧通过 `api.subscribe()` 获得 `std::sync::mpsc::Receiver<Event>`。事件流不落盘；除盒/快照/会话/进程/策略事件外，驱动不可用导致 ICMP 限制未完全执行时会发布 `PolicyWarning` 事件。快照、恢复、重置和导出使用 `create_snapshot`、`restore_snapshot`、`reset_data`、`export` 等 `Isobox` 方法，具体签名见 [`crates/isobox/src/api.rs`](crates/isobox/src/api.rs)。

## 文档

- [docs/design.md](docs/design.md)：v1 设计共识、盒目录布局、helper 权限模型与事件语义。
- [docs/v2-kernel-isolation.md](docs/v2-kernel-isolation.md)：v2 文件/注册表虚拟化、ICMP callout 与驱动架构评审。
- [docs/v3-capabilities.md](docs/v3-capabilities.md)：面向未来 UI 适配的 v3 库扩展能力清单与优先级。
- [drivers/isobox-fs-rs/README.md](drivers/isobox-fs-rs/README.md)：驱动实现细节与手动加载说明。
- [crates/isobox/include/isobox.h](crates/isobox/include/isobox.h)：C ABI 完整声明。
- [crates/isobox/examples/elevate_smoke.rs](crates/isobox/examples/elevate_smoke.rs)：交互式 UAC 提权冒烟示例。

## 开发与测试

宿主机格式、Clippy（包含 `os-tests` 目标编译）与单元测试：

```powershell
cargo fmt --all -- --check
cargo clippy -p isobox --all-targets --features os-tests -- -D warnings
cargo test -p isobox
```

驱动共享核心的宿主机测试：

```powershell
Push-Location drivers/isobox-fs-rs
cargo test --manifest-path ..\isobox-driver-core\Cargo.toml
Pop-Location
```

真实操作系统集成测试必须在**管理员终端**运行，会创建并清理真实本地账户、用户目录与临时目录，非管理员会直接报错而不会跳过：

```powershell
cargo test -p isobox --features os-tests --test os_tests -- --test-threads=1
```

其中依赖内核驱动的测试（包括带 `_with_driver` 后缀的用例和驱动安装/卸载用例）只能在已开启测试签名的专用 VM 中运行：把签名后的 `isobox-fs.sys` 与 `isobox-helper.exe` 放在同一个仅管理员可写的目录，并通过 `ISOBOX_HELPER`（以及需要时 `ISOBOX_VIRT_PROBE`）指向测试用的 helper 与 `isobox-virt-probe.exe`。不要在普通开发主机或生产机器上加载测试签名驱动；普通开发主机没有测试签名驱动时，只运行不依赖驱动的用例。CI 只在 `windows-latest` 上运行格式检查、Clippy 和宿主机单元测试，不构建或加载驱动。

交互式 UAC 提权冒烟：把 `isobox-helper.exe` 放入仅管理员可写目录（例如 `C:\Program Files\isobox-smoke\`），在非提权终端运行：

```powershell
$env:ISOBOX_HELPER = 'C:\Program Files\isobox-smoke\isobox-helper.exe'
cargo run -p isobox --example elevate_smoke
```

## 兼容性与已知限制

- **平台与桌面**：仅支持 Windows x64；GUI 程序显示在宿主当前交互桌面，同桌面下无法阻断截屏。Job UI 限制可阻断剪贴板读写与跨进程窗口句柄，但不是完整桌面隔离。
- **驱动签名**：仓库不提供已正式签名的驱动或安装器；正常启用了驱动签名强制/Secure Boot 的系统只接受受信任签名，测试签名仅限专用测试 VM。
- **文件虚拟化**：启用文件策略时，TxF 事务化创建 fail-closed 返回不支持；硬链接仅在源和目标都位于盒 profile 内时允许，其他硬链接创建被拒绝。copy-up 保留内容、时间戳、基本属性、DACL（并注入沙盒账户 full-control ACE）与稀疏空洞，但不强制复制宿主 OWNER/GROUP/SACL（受沙盒令牌权限限制）。
- **注册表虚拟化**：透明重定向覆盖 `HKLM`/`HKCR`（HKCR 归并到 `HKLM\SOFTWARE\Classes`），`HKCU` 直通沙盒账户自有 hive；显式映射只接受 `HKLM`。事务化访问以及 `RegLoadKey`/`RegUnLoadKey`/`RegRestoreKey`/`RegSaveKey`/`RegReplaceKey` 对启用策略的沙盒 SID fail-closed。
- **ICMP 与网络**：ICMP 出站策略覆盖 IPv4 type 8/10/13/15/17 与 IPv6 type 128/139 查询报文，错误/应答/ND/MLD 放行，入站 ICMP 不按沙盒 SID 过滤；标准沙盒账户的 raw ICMP 发送由 Windows 拒绝。域名白名单在策略应用时解析，DNS 地址变化后需重新应用策略或启动新会话。
- **驱动缺失**：启用 `virtualization.files` 的会话启动失败关闭；仅配置限制性 ICMP 策略而未启用文件虚拟化时，TCP/UDP 过滤继续生效，ICMP 限制降级并发出 `PolicyWarning`。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE)。
