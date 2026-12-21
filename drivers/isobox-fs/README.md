# isobox-fs (P1 kernel minifilter prototype)

可选的内核驱动原型，不在默认 Cargo workspace / CI 中构建。实现内容：

- 以 altitude `370000` 注册 minifilter（`isobox-fs`）；当前仅注册 `IRP_MJ_CREATE` 透传占位回调，文件虚拟化回调在 P2 实现。
- 创建控制设备 `\Device\IsoboxControl` / 符号链接 `\DosDevices\IsoboxControl`，SDDL 仅允许 `SYSTEM` 与 `Administrators` 完全访问。
- 处理 IOCTL：
  - `0x0022A004` `IOCTL_ISOBOX_SET_BOX_POLICY`（function `0x801`）
  - `0x0022A008` `IOCTL_ISOBOX_REMOVE_BOX`（function `0x802`）
  - 载荷格式与 `crates/isobox/src/driver.rs` 一致（版本 1，UTF-16LE 字符串，每盒策略按 box_id 替换/移除）。
- 策略表通过自旋锁保护；解析失败返回 `STATUS_INVALID_PARAMETER`。P2 回调实现前，携带 `files` 标志的策略返回 `STATUS_NOT_SUPPORTED`（fail-closed），不会在回调尚未实现时放行写穿透。
- `virt_core.c/.h`：文件虚拟化路由核心（纯 C，可宿主机测试）：按显式映射/盒 profile/系统关键目录/虚拟化根（`C:\Users`、`C:\ProgramData`、`C:\Program Files`、`C:\Program Files (x86)`）判定 read/write/delete/enum 路由，并构造 `<box_dir>\virtual\<Drive>\...` 与墓碑路径；畸形路径（相对路径、`.`/`..`、空组件）fail-closed。

## 构建

需要 WDK（含 `km\fltKernel.h`）与 Visual Studio C++ 工具链。当前在 WDK 10.0.28000 + MSVC 14.52 上验证编译：

```powershell
pwsh -NoProfile -File drivers/isobox-fs/build.ps1
```

产物：`drivers/isobox-fs/build/isobox-fs.sys`（已加入 `.gitignore`）。

纯 C 协议解析器可在宿主机上做单元测试（无需 WDK）：

```powershell
gcc -std=c17 -Wall -Wextra -Werror -I drivers/isobox-fs `
  drivers/isobox-fs/tests/wire_test.c drivers/isobox-fs/policy_wire.c `
  -o target/wire_test.exe
target/wire_test.exe

gcc -std=c17 -Wall -Wextra -Werror -I drivers/isobox-fs `
  drivers/isobox-fs/tests/virt_core_test.c drivers/isobox-fs/virt_core.c `
  -o target/virt_core_test.exe
target/virt_core_test.exe
```

## 测试签名 VM 中的加载步骤（尚未在当前宿主验证）

不要在开发主机上直接加载未签名驱动；在开启测试签名的专用 VM 中：

```powershell
bcdedit /set testsigning on   # 管理员；需重启 VM
sc.exe create isobox-fs type= kernel start= demand binPath= C:\isobox-fs.sys
sc.exe start isobox-fs
fltmc filters                 # 应看到 isobox-fs (370000)
sc.exe stop isobox-fs
sc.exe delete isobox-fs
```

正式发布前需要正式签名（WHQL/Attestation），且驱动保持可选：未安装时库按 v1 语义运行，启用 `virtualization.files` 的策略 fail-closed。
