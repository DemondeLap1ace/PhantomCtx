# PhantomCtx

> 基于 [r3xmax/PhantomCtx](https://github.com/r3xmax/PhantomCtx) 的 Activation Context 劫持研究与工程化实现。仅用于授权的安全研究、红队评估和本地测试。

## 简介

PhantomCtx 通过修改目标进程的 Activation Context，把 IAT 中对指定 DLL 的解析重定向到同目录代理 DLL。代理负责转发原始导出，并可从内嵌 `RCDATA` 资源中内存映射载荷，无需把临时 DLL 释放到磁盘。

本仓库保留原作者 Activation Context 劫持主线，并新增原生 x64 PE 门禁、代理分析/生成/验证、内嵌载荷启动、三文件交付验收和结构化 JSON 测试证据。

## 主要能力

- `recon`：查看目标或运行中进程的 AC 重定向和已加载模块。
- `gate`：不启动目标，静态检查载荷是否为兼容的原生 x64 PE。
- `proxy analyze`：解析目标导入、原始 DLL 导出、forwarder 和依赖闭包。
- `proxy generate`：生成 `.def`、bootstrap、`RCDATA` 资源、代理 DLL 和 manifest。
- `proxy verify`：逐项验证代理导出是否转发到随机命名的原始 DLL。
- `spawn` / `runtime`：对挂起进程或运行中进程执行 AC 替换。
- 内嵌载荷：生成的代理在进程内手工映射载荷，调用 TLS 回调和 `DllMain`，再显式调用入口导出（如 `StartW`）。
- 测试证据：结果写入 `tests/results/*.json`。

## 构建

要求：Windows x64、Visual Studio（MSVC）和 Windows SDK。在包含 `compile.bat` 的目录中，使用 **x64 Native Tools Command Prompt** 执行：

```bat
compile.bat
```

输出为 `x64\PhantomCtx.exe`。`proxy generate` 还要求 PATH 中能定位 `cl.exe`、`lib.exe` 和 `rc.exe`。

## 快速使用

```bat
:: 侦察目标
PhantomCtx.exe -m recon -s spawn -p %SystemRoot%\System32\mpnotify.exe

:: 载荷兼容性门禁
PhantomCtx.exe -m gate -p %SystemRoot%\System32\mpnotify.exe -d advapi32.dll --dll-path .\payload.dll

:: 分析目标导入与依赖闭包
PhantomCtx.exe -m proxy -s analyze -p %SystemRoot%\System32\mpnotify.exe -d advapi32.dll

:: 生成代理和随机命名的原始 DLL staging 副本
PhantomCtx.exe -m proxy -s generate -p %SystemRoot%\System32\mpnotify.exe -d advapi32.dll ^
  --original-dll %SystemRoot%\System32\advapi32.dll --payload .\payload.dll ^
  --entry StartW --out-dir .\proxy

:: 验证代理导出
PhantomCtx.exe -m proxy -s verify -p %SystemRoot%\System32\mpnotify.exe -d advapi32.dll ^
  --dll-path .\proxy\advapi32.dll

:: 对挂起目标执行 AC 替换
PhantomCtx.exe -m spawn -s patch-entry -p %SystemRoot%\System32\mpnotify.exe ^
  -d advapi32.dll --dll-path .\proxy\advapi32.dll
```

## 测试

```bat
cmd /c tests\run_gate_tests.cmd
cmd /c tests\run_proxy_cli_contract_tests.cmd
cmd /c tests\run_wp2_a2_mpnotify_advapi32.cmd
```

真实目标测试需要原生 x64 PowerShell、有效的 Microsoft 签名宿主和 MSVC 工具链。完整三文件包由验收脚本组装和校验。

## 当前边界

- 仅支持原生 x64。
- `gate` 是 PE/导入兼容性门禁，不是 Authenticode 签名门禁。
- `proxy generate` 依赖 MSVC；默认只展开一层 forwarder。
- 内嵌载荷映射只处理普通导入和 `DIR64` 重定位；不支持 delay import、PEB 模块登记和 `DLL_PROCESS_DETACH`，映射区保持 RWX。
- 三文件交付由测试脚本组装；CLI 只负责生成代理并 staging 原始 DLL。
- 原 AC 解除映射后无法完整回滚；`runtime` 模式需自行评估影响。
- 当前真实闭环只验证了 `mpnotify.exe!advapi32.dll`，载荷是业务测试夹具，不是生产载荷。

## 免责声明

本项目仅用于授权环境中的安全研究和测试。使用者需自行确保行为符合法律法规和授权范围。原项目版权与许可见 `LICENSE`。
