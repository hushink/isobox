# isobox-fs (P1 kernel minifilter prototype)

随主程序强制安装的内核驱动原型（按评审结论；当前开发阶段尚未发布签名产物），不在默认 Cargo workspace / CI 中构建。实现内容：

- 以 altitude `370000` 注册 minifilter（`isobox-fs`）；当前仅注册 `IRP_MJ_CREATE` 透传占位回调，文件虚拟化回调在 P2 实现。
- 创建控制设备 `\Device\IsoboxControl` / 符号链接 `\DosDevices\IsoboxControl`，SDDL 仅允许 `SYSTEM` 与 `Administrators` 完全访问。
- 处理 IOCTL：
  - `0x0022A004` `IOCTL_ISOBOX_SET_BOX_POLICY`（function `0x801`）
  - `0x0022A008` `IOCTL_ISOBOX_REMOVE_BOX`（function `0x802`）
  - 载荷格式与 `crates/isobox/src/driver.rs` 一致（版本 2，UTF-16LE 字符串，含文件映射列表与显式注册表映射列表；每盒策略按 box_id 替换/移除）。
- 策略表通过自旋锁保护；解析失败返回 `STATUS_INVALID_PARAMETER`。P2 回调实现前，携带 `files` 标志的策略返回 `STATUS_NOT_SUPPORTED`（fail-closed），不会在回调尚未实现时放行写穿透。
- `virt_core.c/.h`：文件虚拟化路由核心（纯 C，可宿主机测试）：显式映射/盒 profile/盒内部路径优先；`strategy` 默认为虚拟化（未映射写/删全部重定向，读/枚举先虚拟层后宿主），可选拒绝策略（拒绝未映射写/删，读/枚举走宿主）；构造 `<box_dir>\virtual\<Drive>\...` 与墓碑路径；畸形路径（相对路径、`.`/`..`、空组件）fail-closed。
- `reg_virt.c/.h`：P4 注册表透明虚拟化路由核心（纯 C + 宿主机测试）：HKCU 自有 hive 直通；显式注册表映射优先（只读映射写/删拒绝）；未映射 HKLM/HKCR 读/枚举走虚拟优先合并、写/删重定向到虚拟键/墓碑存储 `<virtual_base>\Keys\<HKLM|HKCR>\...`；其他 hive 写拒绝；畸形路径 fail-closed。
- `icmp_policy.c/.h`：P5 ICMP echo 策略判定核心（纯 C + 宿主机测试）：allow-all / deny-all / IPv4+IPv6 CIDR 白名单匹配，与 Rust `NetworkPolicy` 语义一致并 fail-closed。
- `sid_util.c/.h`：SID 字符串到二进制 SID 解析器（纯 C + 宿主机测试），供按调用方 SID 查找盒策略使用。
- 驱动回调现状：`IRP_MJ_CREATE` pre 回调已实现 **deny 策略**（按调用方 SID 匹配策略、把策略路径经 `FltGetVolumeFromName`/`FltGetVolumeName` 转为 NT 设备路径、拒绝未映射/盒内部/只读映射写与删除；虚拟化策略仍返回 `STATUS_NOT_SUPPORTED` 保持 fail-closed）。该回调已编译通过但尚未在测试签名 VM 运行验证。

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

gcc -std=c17 -Wall -Wextra -Werror -I drivers/isobox-fs `
  drivers/isobox-fs/tests/reg_virt_test.c drivers/isobox-fs/reg_virt.c `
  -o target/reg_virt_test.exe
target/reg_virt_test.exe

gcc -std=c17 -Wall -Wextra -Werror -I drivers/isobox-fs `
  drivers/isobox-fs/tests/icmp_policy_test.c drivers/isobox-fs/icmp_policy.c `
  -o target/icmp_policy_test.exe
target/icmp_policy_test.exe

gcc -std=c17 -Wall -Wextra -Werror -I drivers/isobox-fs `
  drivers/isobox-fs/tests/sid_util_test.c drivers/isobox-fs/sid_util.c `
  -o target/sid_util_test.exe
target/sid_util_test.exe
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

驱动随主程序强制安装；正式发布前需要正式签名（WHQL/Attestation）。驱动缺失时启用 `virtualization.files` 的策略 fail-closed。
