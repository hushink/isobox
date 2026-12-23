# 驱动 CI 构建与自签名测试

仓库通过 `.github/workflows/driver-ci.yml` 在 GitHub Actions 的
`windows-latest` 上自动构建、测试并使用**每次运行动态生成的自签名测试
证书**签名驱动。构建步骤参考
[`microsoft/Windows-rust-driver-samples`](https://github.com/microsoft/Windows-rust-driver-samples/blob/main/.github/workflows/build.yaml)：
复用 `microsoft/windows-drivers-rs` 的 `.github/actions/install-llvm` 与
`install-wdk`，再调用本仓库的 `drivers/isobox-fs-rs/build.ps1`。

> 当前阶段**不发布正式驱动，也不创建 GitHub Release**；CI 只产出测试签名
> artifact，供开启 `testsigning` 的隔离 VM 加载验证。正式发布的
> Microsoft Attestation/WHQL 流程留待后续接入。

## 流水线概览

触发：`push`、`pull_request`、`workflow_dispatch`。无需配置任何 GitHub
Secrets。

`build` 任务：

1. 安装 LLVM/Clang `17.0.6`（向 `bindgen` 提供 `LIBCLANG_PATH`）；
2. 安装 WDK `10.0.26100` NuGet 包（`install-wdk` 导出 `WDKContentRoot`，
   `build.ps1` 同时兼容本机 `Program Files (x86)\Windows Kits\10` 布局）；
3. 安装 Rust nightly（驱动 `rust-toolchain.toml` / `wdk-build` 需要），运行
   `isobox-driver-core` 宿主机测试；
4. 构建 release 驱动 `isobox-fs.sys`；
5. 安装 Rust stable，构建宿主 `isobox-helper.exe`；
6. 在 runner 临时生成一次性自签名测试证书（`CN=IsoboxTestDriver`，RSA 3072，
   SHA256，有效期 2 年），用 `drivers/isobox-fs-rs/sign.ps1 -Mode Test` 签名
   `isobox-fs.sys` 与 `isobox-helper.exe`；
7. 将测试证书临时导入 runner 的 `LocalMachine\Root` 与
   `LocalMachine\TrustedPublisher`，通过 `Get-AuthenticodeSignature` 校验
   签名状态为 `Valid`，随后从证书存储删除临时证书与 PFX；
8. 上传 `driver-test-signed` artifact（保留 14 天）。

Artifact 内容：

| 文件 | 说明 |
| --- | --- |
| `isobox-fs.sys` | 测试签名后的内核 minifilter 驱动 |
| `isobox-helper.exe` | 测试签名后的提权 helper（需与 `.sys` 置于同一受保护目录） |
| `isobox-test.cer` | 本次构建的测试证书公钥，用于在 VM 中建立信任 |
| `TEST_SIGNED.txt` | 测试签名警告与加载说明 |
| `SHA256SUMS.txt` | 上述文件的 SHA-256 |
| `LICENSE`、`driver-ci-signing.md` | 许可证与本文档 |

测试证书的私钥只存在于本次 runner 进程与临时 PFX 中，任务结束即删除，不会
写入仓库或 artifact；每次运行的证书都不同，下载 artifact 后必须同时导入
`isobox-test.cer`。

## 在 testsigning VM 中使用 artifact

仅用于**开启 `testsigning` 且关闭 Secure Boot 的隔离测试 VM**：

```powershell
# 管理员 PowerShell（测试 VM）
bcdedit /set testsigning on
# 重启；Hyper-V Gen2 需先在 VM 设置中关闭 Secure Boot
bcdedit /enum {current}          # 确认 testsigning Yes

# 信任本次 artifact 的测试证书
Import-Certificate -FilePath .\isobox-test.cer -CertStoreLocation Cert:\LocalMachine\Root
certutil.exe -addstore -f TrustedPublisher .\isobox-test.cer
```

把 `isobox-fs.sys` 与 `isobox-helper.exe` 放入同一仅管理员可写目录（例如
`C:\Program Files\isobox`），设置 `ISOBOX_HELPER` 或调用
`Isobox::ensure_driver()` / 启用 `virtualization.files = true` 后启动会话，
由 helper 安装并启动驱动。验证：

```powershell
sc.exe query isobox-fs          # RUNNING
fltmc.exe filters               # 应看到 isobox-fs (altitude 370000)
```

不要把测试签名包用于普通主机或生产机器。

## 本地构建与签名脚本

构建（本机需要 WDK、MSVC、nightly Rust 与 LLVM/libclang）：

```powershell
pwsh -NoProfile -File drivers/isobox-fs-rs/build.ps1 -Configuration Release
```

`build.ps1` 会识别 `WDKContentRoot`（CI NuGet 解压目录的 `c\` 或自定义根），
否则使用 `C:\Program Files (x86)\Windows Kits\10`；并在
`target/wdk-compat` 建立兼容根、按需借用共享头文件。

`drivers/isobox-fs-rs/sign.ps1` 可独立使用：

```powershell
$env:ISOBOX_SIGN_PFX_PASSWORD = 'pfx-password'

# 测试签名：校验签名完整性、签名证书存在及指纹匹配
pwsh -NoProfile -File drivers/isobox-fs-rs/sign.ps1 `
  -Mode Test `
  -PfxPath .\isobox-test.pfx `
  -Files @('.\isobox-fs.sys', '.\isobox-helper.exe')

# 正式签名校验（本地/未来 CI 使用）：校验 /pa 与内核 /kp
pwsh -NoProfile -File drivers/isobox-fs-rs/sign.ps1 `
  -Mode Release `
  -PfxPath .\isobox-release.pfx `
  -Files @('.\isobox-fs.sys', '.\isobox-helper.exe') `
  -KernelDriver .\isobox-fs.sys
```

脚本自动查找 `signtool.exe`（优先 `WindowsSdkBinPath`，否则搜索 Windows
Kits 10 最新版本）。

## 正式发布说明（暂未启用）

Windows 10 1607+ 上，普通 Authenticode/EV 证书单独签名不能通过内核签名策略
`/kp`；正式可加载驱动必须获得 Microsoft **Attestation signing** 或
**WHQL/HLK** 签名（通过 Partner Center / Hardware Dev Center 提交）。因此：

- 当前 CI 不创建 release tag 发布，也不要求配置发布证书；
- 将来恢复正式发布时，可基于 `sign.ps1 -Mode Release` 与 `/kp` 校验增加
  发布任务，并接入 Partner Center/SDCM Attestation 流程或 Microsoft 已签名
  的驱动包；
- 不要用自签名或未通过 `/kp` 的驱动冒充正式发布驱动。

## 常见失败

- `Import-Certificate`/信任失败或签名状态不是 `Valid`：确认 runner 处于
  管理员上下文，`certutil -addstore` 对 `LocalMachine\Root` 与
  `TrustedPublisher` 成功。
- `signtool.exe not found`：确认 Windows SDK 已安装或 `WindowsSdkBinPath`
  正确。
- `libclang` 缺失：确认已安装 LLVM/Clang 且 `clang.exe` 在 `PATH`。
- WDK 路径问题：确认 `WDKContentRoot` 指向包含 `Include`/`Lib` 的目录，或
  本机安装于 `Program Files (x86)\Windows Kits\10`。
- VM 加载仍报 577：确认 VM 已开启 `testsigning`、关闭 Secure Boot，并导入
  了本次 artifact 对应的 `isobox-test.cer`。
