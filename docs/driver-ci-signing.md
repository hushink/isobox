# 驱动 CI 构建、签名与发布

仓库通过 `.github/workflows/driver-ci.yml` 在 GitHub Actions 的
`windows-latest` 上自动构建、测试、签名并发布 `isobox-fs.sys` 与配套的
`isobox-helper.exe`。构建步骤参考
[`microsoft/Windows-rust-driver-samples`](https://github.com/microsoft/Windows-rust-driver-samples/blob/main/.github/workflows/build.yaml)：
复用 `microsoft/windows-drivers-rs` 的 `.github/actions/install-llvm` 与
`install-wdk`，再调用本仓库的 `drivers/isobox-fs-rs/build.ps1`。

## 流水线概览

| 触发 | 行为 | 产物 |
| --- | --- | --- |
| `pull_request` / 分支 `push` / `workflow_dispatch` | 构建驱动与宿主 helper，运行 `isobox-driver-core` 宿主机测试；配置了测试证书时额外生成测试签名副本 | Actions artifact：`driver-unsigned`；有测试签名密钥时另有 `driver-test-signed` |
| tag `v*-test`（例如 `v0.1.0-test`、`v0.1.0-test.1`） | 使用测试证书签名并创建 **prerelease** | GitHub prerelease（zip、签名后的 `.sys`/helper、`SHA256SUMS.txt`、`TEST_SIGNED.txt`） |
| tag `v*`（例如 `v0.1.0`） | 使用发布证书签名，校验 Authenticode（`/pa`）与内核模式签名策略（`/kp`）后创建正式 release | GitHub Release（zip、签名后的 `.sys`/helper、`SHA256SUMS.txt`、`SIGNATURES.txt`） |

构建环境（由工作流自动安装）：

- LLVM/Clang `17.0.6`（向 `bindgen` 提供 `LIBCLANG_PATH`）；
- WDK `10.0.26100`（NuGet 包；`install-wdk` 导出 `WDKContentRoot`，
  `build.ps1` 同时兼容本机 `Program Files (x86)\Windows Kits\10` 布局）；
- Rust nightly（驱动 `rust-toolchain.toml` / `wdk-build` 需要）与 stable
  （宿主 workspace helper 构建需要）。

`build.ps1` 在 `WDKContentRoot` 指向 NuGet 解压目录时会建立
`target/wdk-compat` 兼容根，并在需要时从本机 Windows SDK 借用
`shared\specstrings.h`；本地开发仍可直接运行：

```powershell
pwsh -NoProfile -File drivers/isobox-fs-rs/build.ps1 -Configuration Release
```

## 配置签名密钥

所有密钥只保存在 GitHub 加密 Secrets 中，禁止提交 `.pfx`、密码或 base64
文本到仓库。把证书导出为带私钥的 PFX 后生成 base64：

```powershell
[Convert]::ToBase64String([IO.File]::ReadAllBytes('isobox-test.pfx'))
```

### 1. 测试签名（CI / testsigning VM）

在仓库 **Settings → Secrets and variables → Actions → Repository secrets**
配置：

| Secret | 说明 |
| --- | --- |
| `DRIVER_TEST_PFX_BASE64` | 测试代码签名 PFX 的 base64（无换行也可，工作流会去掉空白） |
| `DRIVER_TEST_PFX_PASSWORD` | PFX 密码 |

配置后，每次构建与 PR 都会额外上传 `driver-test-signed` artifact；
未配置时测试签名步骤自动跳过，不会让 fork PR 失败。测试签名副本只用于开启
`testsigning` 的隔离 VM，**不要在正常主机或生产环境加载**。

### 2. 发布签名（GitHub Release）

在仓库 **Settings → Environments** 创建 `driver-release` 环境（建议配置
required reviewers 与仅允许 `v*` tag 部署），在该环境中配置：

| Secret | 说明 |
| --- | --- |
| `DRIVER_RELEASE_PFX_BASE64` | 发布代码签名 PFX 的 base64 |
| `DRIVER_RELEASE_PFX_PASSWORD` | PFX 密码 |

工作流用 `drivers/isobox-fs-rs/sign.ps1` 对驱动与 helper 签名：

- 签名算法 `SHA256`，正式发布使用 RFC 3161 时间戳
  （`http://timestamp.digicert.com`）；
- 对 helper 与驱动执行 `signtool verify /pa /v` 及
  `Get-AuthenticodeSignature` 状态校验；
- 对驱动额外执行 `signtool verify /kp /v`（内核模式签名策略）。

> **内核驱动签名限制（重要）**：Windows 10 1607+ 上，普通 Authenticode /
> EV 证书单独签名不能通过 `/kp`，内核驱动还需要 Microsoft **Attestation
> signing** 或 **WHQL/HLK** 签名（通过 Partner Center / Hardware Dev
> Center 提交获得 Microsoft Windows Hardware Compatibility Publisher 签名）。
> 因此正式 `v*` release 在 `/kp` 失败时会主动失败，不会发布无法在正常
> Windows 上加载的驱动。`v*-test` prerelease 通道使用测试证书，仅用于
> testsigning VM，不要求 `/kp`。
>
> 若需要把 Microsoft Attestation/WHQL 提交流程也完全自动化，需要额外准备
> 驱动包 CAB（含 INF/PDB）与 Partner Center 凭据，并在工作流中接入
> Hardware Dashboard API（例如 Microsoft SDCM）；当前工作流只负责可重复
> 构建、测试、测试签名与通过 `/kp` 的正式签名发布门禁。

## 本地签名脚本

`drivers/isobox-fs-rs/sign.ps1` 可独立使用：

```powershell
$env:ISOBOX_SIGN_PFX_PASSWORD = 'pfx-password'

# 测试签名（校验签名存在且证书指纹匹配）
pwsh -NoProfile -File drivers/isobox-fs-rs/sign.ps1 `
  -Mode Test `
  -PfxPath .\isobox-test.pfx `
  -Files @('.\isobox-fs.sys', '.\isobox-helper.exe')

# 正式签名（校验 /pa 与内核 /kp）
pwsh -NoProfile -File drivers/isobox-fs-rs/sign.ps1 `
  -Mode Release `
  -PfxPath .\isobox-release.pfx `
  -Files @('.\isobox-fs.sys', '.\isobox-helper.exe') `
  -KernelDriver .\isobox-fs.sys
```

脚本会自动寻找 `signtool.exe`（优先 `WindowsSdkBinPath`，否则搜索 Windows
Kits 10 最新版本）。签名完成后，正式通道应同时检查 `SHA256SUMS.txt` 与
`SIGNATURES.txt`（发布附件中生成）。

## 发布包内容

正式 release 与测试 prerelease 的 zip 包含：

- `isobox-fs.sys`：签名后的内核 minifilter 驱动；
- `isobox-helper.exe`：与驱动同级的提权 helper（helper 安装驱动时要求两者
  位于同一仅管理员可写目录）；
- `LICENSE`、`driver-ci-signing.md`；
- `SHA256SUMS.txt`、`SIGNATURES.txt`；
- 测试 prerelease 额外包含 `TEST_SIGNED.txt`。

部署时按仓库 README 将 `isobox-fs.sys` 与 `isobox-helper.exe` 放入同一
受保护目录，并设置 `ISOBOX_HELPER` 或让宿主应用位于同目录。

## 常见失败

- `Test signing skipped`：未配置 `DRIVER_TEST_PFX_*`，属于正常行为（fork PR
  没有 secrets）。
- `Missing signing secrets for tag ...`：`driver-release` 环境未配置对应
  Secrets，或 tag 通道与密钥不匹配（`-test` tag 用测试密钥，正式 tag 用发布
  密钥）。
- `/kp` 失败：驱动没有 Microsoft Attestation/WHQL 签名；检查发布证书是否
  满足内核签名要求，或改用 `v*-test` 通道在 testsigning VM 中验证。
- `signtool.exe not found` / `libclang` 缺失：确认 Windows SDK 已安装、
  `WindowsSdkBinPath` 正确，或本机已安装 LLVM 并设置 `LIBCLANG_PATH`。
- WDK 路径问题：确认 `WDKContentRoot` 指向包含 `Include`/`Lib` 的目录
  （NuGet 解压目录的 `c\` 或 `Program Files (x86)\Windows Kits\10`）。
