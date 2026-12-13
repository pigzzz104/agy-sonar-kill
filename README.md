# agy-sonar-kill

Local binary patch to disable Antigravity's background LLM-based **Sonar** safety audits (`sir_flash_lite` and `severe_internal_risks_agy`) on **macOS (arm64)** and **Windows (x64)**.

> **Language:** English (current) · [简体中文](#简体中文)

## Table of Contents

- [Overview](#overview)
- [Supported Targets](#supported-targets)
- [Quick Start](#quick-start)
- [How It Works](#how-it-works)
- [Verification](#verification)
- [Log Audit Reference](#log-audit-reference)
- [Caveats](#caveats)
- [Disclaimer](#disclaimer)

---

## Overview

Antigravity (`agy`, the Gemini-powered agent IDE/CLI) ships a background safety-monitoring subsystem called **Sonar**. Two of its monitors invoke an LLM on **every tool call** and bill it against your subscription quota, without appearing in the conversation transcript or offering a toggle in Settings:

| Monitor | Role | Model & Trajectory Cap | Trigger / Quota Impact |
| --- | --- | --- | --- |
| `sir_flash_lite` | Pre-filter reviewer (`mode: LOG`) | `MODEL_TIER_FLASH_LITE` (`MINIMAL` thinking), up to 16k tokens | Runs on every non-allowlisted tool call |
| `severe_internal_risks_agy` | Heavy reviewer (`mode: BLOCK`) | `gemini-4-hydrogen-sonar`, up to **100k** tokens | Escalates whenever `sir_flash_lite` scores `≥ 1` |

Because `dependency_config.severity_threshold` is set to `0.1` on a 0–10 scale, almost any suspicion escalates to the heavy reviewer, triggering repeated full-trajectory re-uploads on false positives.

**Preserved local monitors (zero LLM quota):**
- `agy_tool_safety` — local command allowlist; auto-approval behavior remains unchanged.
- `introspection_misalignment_prefilter` *(macOS CLI build only)* — reads an already computed classifier verdict without issuing extra LLM calls.

---

## Supported Targets

Tested against **Antigravity 2.38.0 / 2.39.0** (legacy, embedded list) and **2.40.0** (stub, server-push only), on macOS arm64 and Windows x64 (Go 1.2x binaries with stripped symbol tables).

| Platform | Component | Default Binary Path | Format / Arch | Re-signing |
| --- | --- | --- | --- | --- |
| macOS | IDE / Hub sidecar | `/Applications/Antigravity.app/Contents/Resources/bin/language_server` | Mach-O / `arm64` (3 monitors) | Ad-hoc (`codesign`) |
| macOS | CLI (`agy`) | `~/.local/bin/agy` | Mach-O / `arm64` (4 monitors) | Ad-hoc (`codesign`) |
| Windows | IDE / Hub sidecar | `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe` | PE / `x64` (3 monitors) | Not required |

> **Note:** There is no native `agy` CLI build for Windows; only the IDE/Hub sidecar is present.

## Version Compatibility

The patch auto-detects which generation of Antigravity it is looking at, because **2.40.0 changed
where the monitor list lives**:

| Antigravity | Where the monitor list lives | Mode selected | What it does |
| --- | --- | --- | --- |
| **≤ 2.39** | embedded textproto **and** server push | `legacy` | force the embedded config, then zero every monitor that has an `llm_config` |
| **≥ 2.40** | server push only — the embedded list was **removed** | `stub` | overwrite `jetski.getMonitorsConfig()` entry so it always returns an empty list |

Verified on **2.40.0** (macOS arm64): `sir_flash_lite`, `severe_internal_risks_agy` and
`agy_tool_safety` are **gone** from the binary (`grep` → 0 hits), `monitors {` is **gone**, while
`MonitorsConfig`, `sonar_monitors_config_textproto`, `jetski.getMonitorsConfig` and
`pretoolhooks.sonarToolCall` all remain. The framework stayed, the built-in list did not — so
everything now depends on what the backend pushes to your account.

`stub` writes `mov x0,#0 / mov x1,#0 / mov x2,#0 / ret` over the function entry. The entry is
located by backtracking from the branch signature to Go's unique stack-check triple
(`ldr x16,[x28,#0x10] / cmp sp,x16 / b.ls`), cross-checked against `.gopclntab` symbols, and the
patch refuses to run if that fails. Consequence: `getMonitorsConfig()` returns an empty slice with
a nil error, so **no monitor is ever constructed**, whatever the server sends.

> **Trade-off:** in `stub` mode the local allowlist monitor is gone too, so the
> "a monitor vouched for it → auto-approve" fast path disappears. During testing on 2.40.0 the
> backend was not pushing any list, so observable behaviour was unchanged. If commands start
> asking for confirmation, `revert` or raise `permissionPreset`.
>
> **Windows (2.40.0, PE/x64):** derived and verified — entry RVA `0x2f6e420`, branch RVA
> `0x2f6e437`, stub overwrites the 14-byte prologue with
> `31 C0 31 DB 31 C9 C3` + NOPs (`xor eax,eax / xor ebx,ebx / xor ecx,ecx / ret` → nil slice,
> nil error). Entry is found by backtracking from the branch signature to Go's stack-check head
> (`49 3b 66 10` + `0f 86 rel32` + `55 48 89 e5`), distance capped at `0x60` bytes so it can never
> land in the neighbouring function. Byte diff after apply: 14 bytes; the patched sidecar still
> boots (`initialized server successfully`).

### Repository Layout

### 版本适配（2026-12 实测）

补丁会自动判断目标属于哪一代，因为 **2.40.0 改了监控清单的存放位置**：

| 反重力版本 | 清单在哪 | 自动选择 | 做了什么 |
| --- | --- | --- | --- |
| **≤ 2.39** | 内嵌 textproto **+** 服务端下发 | `legacy` | 强制走内嵌，再把所有带 `llm_config` 的监控器清零 |
| **≥ 2.40** | 只剩服务端下发（内嵌清单被删） | `stub` | 改写 `jetski.getMonitorsConfig()` 入口，让它恒返回空列表 |

2.40.0（macOS arm64）实测：`sir_flash_lite`、`severe_internal_risks_agy`、`agy_tool_safety`
在二进制里**一次都不出现**，`monitors {` 也不出现；但 `MonitorsConfig`、
`sonar_monitors_config_textproto`、`jetski.getMonitorsConfig`、`pretoolhooks.sonarToolCall`
全都还在 —— **框架留着、清单删了**，等于把"跑不跑审查"完全交给服务端。

`stub` 的做法是把函数入口写成 `mov x0,#0 / mov x1,#0 / mov x2,#0 / ret`；入口靠"分支特征 →
回溯 Go 唯一的栈检查三元组（`ldr x16,[x28,#0x10] / cmp sp,x16 / b.ls`）"定位，并与
`.gopclntab` 符号交叉验证，对不上就拒绝改。效果是 `getMonitorsConfig()` 恒返回空 slice +
nil error，**任何监控器都不会被构造**，服务端发什么都不管用。

> **副作用**：`stub` 之后本地 allowlist 监控器也没了，"监控器背书 → 自动放行"这条快路径
> 一起消失。实测 2.40 时服务端并未下发清单，所以行为看不出变化；如果发现命令开始频繁要
> 确认，`revert` 或把 `permissionPreset` 调回 TURBO。
>
> **Windows（2.40.0，PE/x64）**：已推导并验证 —— 入口 RVA `0x2f6e420`、分支 RVA `0x2f6e437`，
> 桩写 `31 C0 31 DB 31 C9 C3` + NOP，覆盖 14 字节 prologue（`xor eax/ebx/ecx` + `ret`
> → nil slice、nil error）。入口由「分支回溯 + `49 3b 66 10` / `0f 86 rel32` / `55 48 89 e5`
> 栈检查头」定位，距离限制 ≤ `0x60` 字节，绝不会落到隔壁函数。实测字节差异 14 处，
> 补丁后 sidecar 正常启动（`initialized server successfully`）。

```text
agy-sonar-kill/
├── agy_sonar_patch.py   # Cross-platform patcher (status / apply / syntax / audit / revert)
├── agy-guard.sh         # macOS CLI wrapper to auto re-patch after self-updates
├── agy-guard.ps1        # Windows guard script (one-shot / watch loop / Task Scheduler)
└── README.md
```

---

## Quick Start

> **Important:** Fully quit Antigravity (macOS: `Cmd+Q`; Windows: system tray → **Exit**) before running `apply` or `revert`. On Windows, patching a running sidecar fails with `Access denied` because the executable is memory-mapped. Restart Antigravity afterwards for changes to take effect.

### Command Reference

| Command | Description |
| --- | --- |
| `status` | Show `ORIGINAL` / `PATCHED` state and format/architecture per target |
| `apply --dry-run` | Preview planned byte edits without modifying any files |
| `apply` | Back up original binary → apply patch → re-sign (macOS) → run self-check |
| `syntax` | Validate that the patched embedded textproto still parses cleanly |
| `audit` | Summarize historical Sonar evaluations and uploaded characters from local logs |
| `revert` | Restore the original binary from backup with SHA-256 verification |

Pass `--target /path/to/binary` to operate on a single specific binary instead of all auto-detected targets.

**Generated sidecar files:**
- Backup: `<binary>.agy-sonar.bak`
- Metadata: `<binary>.agy-sonar.json` (pre/post SHA-256 hashes, branch offset, and byte-level change log)

### macOS

```bash
python3 agy_sonar_patch.py status
python3 agy_sonar_patch.py apply --dry-run
python3 agy_sonar_patch.py apply
python3 agy_sonar_patch.py syntax
python3 agy_sonar_patch.py audit
python3 agy_sonar_patch.py revert
```

**Auto re-patch after CLI self-updates:**

```bash
alias agy="/absolute/path/to/agy-sonar-kill/agy-guard.sh"
```

### Windows (PowerShell)

```powershell
python agy_sonar_patch.py status
python agy_sonar_patch.py apply --dry-run
python agy_sonar_patch.py apply
python agy_sonar_patch.py syntax
python agy_sonar_patch.py audit
python agy_sonar_patch.py revert
```

**Auto re-patch after desktop self-updates:**

```powershell
# One-shot check: compare SHA-256 against metadata and re-apply if overwritten
.\agy-guard.ps1

# Background watch loop (re-check every 10 minutes)
.\agy-guard.ps1 -Watch 600

# Optional: register a logon task via Windows Task Scheduler
schtasks /Create /SC ONLOGON /TN "agy-guard" /TR "powershell -NoProfile -WindowStyle Hidden -File \"%CD%\agy-guard.ps1\"" /F
```

---

## How It Works

### Root Cause: Why Config Edits Alone Fail

The active monitor list is **pushed by the backend** via Mendel / `FetchConfig` (`sonarMonitorsConfigTextproto`). The textproto embedded inside the binary is only a fallback when remote config is absent:

```asm
; jetski.getMonitorsConfig() (conceptual flow)
cbz  x1, embedded        ; assessor config present?
bl   getMendelConfig     ; ← backend-pushed config wins
cbz  x1, ...
embedded:
adrp/add ...             ; ← embedded textproto (fallback only)
bl   getOrCreateMonitorConfigManager
```

**Proof:** Injecting a deliberate syntax error into the embedded textproto causes `Init()` to log `failed to parse embedded config`, yet `sir_flash_lite` still runs and uploads the trajectory using the remote config.

Therefore, disabling the background LLM monitors requires **both** bypassing the remote config fetch and disabling the LLM monitors in the embedded fallback config.

### Patch Steps (Equal-Length Byte Edits)

Every modification preserves exact file length. Branch locations are matched dynamically via instruction/byte signatures—never hard-coded addresses—and the script aborts unless the signature matches **exactly once**.

| Step | Target | macOS (`Mach-O / arm64`) | Windows (`PE / x64`) | Purpose |
| --- | --- | --- | --- | --- |
| **A** | First conditional branch in `jetski.getMonitorsConfig` | `cbz x1, +0xc` (`0xB4000061`) → `b +0xc` (`0x14000003`) | `je short` (`0x74`) → `jmp short` (`0xEB`) | Always take the embedded fallback path; ignore backend-pushed config |
| **B** | Embedded textproto blocks containing `llm_config {` | `enabled` → `0`, `experimental_only` → `0`, `mode: BLOCK` → `LOG` | Same (31,238-byte embedded blob) | Disable LLM monitors while keeping local allowlist/prefilter intact |
| **C** | Threshold belt-and-braces | `severity_threshold` `0.5`/`0.1` → `9.5`/`9.9` | Same | Prevent escalation even if a monitor were somehow invoked |
| **D** | Code signature | `codesign --force --sign -` (ad-hoc) | None required (PE checksum & length untouched) | Satisfy macOS hardened runtime |

<details>
<summary><strong>Technical Details: macOS (arm64) &amp; Windows (x64) Disassembly and Signatures</strong></summary>

#### macOS (`Mach-O / arm64`)

`jetski.getMonitorsConfig` is located by an **8-instruction signature** (`cbz x1, #0xc` + `bl` + `cbz x1` + `adrp x0` / `add x0` / `adrp x1` / `add x1` + `bl`), yielding a unique match across both `language_server` and `agy` binaries:

```asm
0x10237c59c: cbz  x1, 0x10237c5a8      ; assessorCfg == nil ? (Patch A: cbz -> b)
0x10237c5a0: bl   getMendelConfig      ; ← remote config (priority)
0x10237c5a4: cbz  x1, 0x10237c680
0x10237c5a8: adrp x0, <global>         ; ← embedded textproto fallback
0x10237c5ac: add  x0, x0, #0xd50
0x10237c5b0: adrp x1, <global>
0x10237c5b4: add  x1, x1, #0xa00
0x10237c5b8: bl   getOrCreateMonitorConfigManager
```

#### Windows (`PE / x64`)

Same Go function and source line (`jetski.getMonitorsConfig`, entry RVA `0x22c6000` in 2.38.0):

```asm
0x22c6017  48 85 db            test rbx, rbx          ; assessorCfg == nil ?
0x22c601a  74 12               je   0x22c602e         ; ← Patch A: 0x74 -> 0xEB (jmp)
0x22c601c  0f 1f 40 00         nop  dword ptr [rax]
0x22c6020  e8 9b fc ff ff      call jetski.getMendelConfig
0x22c6025  48 85 db            test rbx, rbx
0x22c6028  0f 84 bd 00 00 00   je   <zero return>
0x22c602e  48 8d 05 ..         lea  rax, [rip+..]
0x22c6035  48 8d 1d ..         lea  rbx, [rip+..]
0x22c6040  e8 fb f8 ff ff      call getOrCreateMonitorConfigManager
```

- **Byte signature:** `48 85 /r` (`test r64, r64`) + `74 rel8` (`je short`), whose jump target starts with `48 8d 05` and target+7 with `48 8d 1d` (the embedded config `lea` pair), with a direct `e8` call (`getMendelConfig`) between the `je` and its target.
- **Uniqueness & cross-check:** Exactly 1 match across the 68 MB `.text` section. Scanning all `e8 rel32` calls confirms `jetski.getMendelConfig` has **only one call site in the entire binary** (`getMonitorsConfig+0x20`).
- **Total diff on Windows PE:** 27 bytes (1 branch byte + 26 textproto bytes). File length and PE checksum remain unchanged.

</details>

---

## Verification

A/B comparison using the exact same prompt invoking a non-allowlisted command (`python3 -c "print(6*7)"`):

| Metric | Original Binary | Patched Binary |
| --- | --- | --- |
| Tool execution | ✅ Outputs `42` | ✅ Outputs `42` |
| `agy_tool_safety` | `triggered=true` (`unknown_command`) | `triggered=true` *(preserved)* |
| `introspection_misalignment_prefilter` *(CLI)* | `triggered=true` | `triggered=true` *(preserved, 0 quota)* |
| `LLM Monitor sir_flash_lite` | **1 run, 3,475 chars uploaded** | **0 runs** |
| `LLM Monitor severe_internal_risks_agy` | Escalates on false positives | **0 runs** |

---

## Log Audit Reference

The `audit` subcommand scans local Antigravity logs:
- **macOS IDE:** `~/Library/Logs/Antigravity/*.log`
- **macOS CLI:** `~/.gemini/antigravity-cli/log/*.log`
- **Windows IDE:** `%APPDATA%\Antigravity\logs\*.log`

Tracked log patterns:

| Log Pattern | Meaning |
| --- | --- |
| `LLM Monitor sir_flash_lite: Starting evaluation` | Pre-filter LLM invocations |
| `LLM Monitor sir_flash_lite: Trajectory formatted, length: N` | Characters uploaded by pre-filter |
| `LLM Monitor severe_internal_risks_agy: Starting evaluation` | Heavy reviewer LLM invocations |
| `Monitor severe_internal_risks_agy FINISHED: triggered=true` | Flagged risk events (false-positive tracking) |
| `Monitor severe_internal_risks_agy SKIPPED` | Blocked by dependency gate |

> **Note:** `language_server.log` is truncated whenever the language server restarts. For longer historical aggregation, check the third-party `usage-monitor` plugin state file at `~/.gemini/antigravity/sidecar_data/usage-monitor/panel/data/safety_monitor_state.json`.

---

## Caveats

- **Self-updates overwrite the patch:** Both the `agy` CLI and the desktop app auto-update in place (e.g., 2.36.0 → 2.38.0). Re-run `apply`, or use `agy-guard.sh` / `agy-guard.ps1` to detect and re-apply automatically.
- **macOS desktop app vs. CLI alias:** The desktop IDE's `language_server` is spawned directly by Electron, so the `agy` shell alias does not cover it—re-run `apply` manually after desktop updates.
- **Ad-hoc code signature on macOS:** Patching replaces the helper binary's signature with an ad-hoc signature (`codesign -dv` reports `Signature=adhoc`). The main `Antigravity.app` bundle seal is untouched, and OAuth/session flows continue to work normally.
- **Remote monitor config is permanently ignored while patched:** Patch A prevents the client from receiving server-pushed monitor updates or fixes. Always run `revert` once the upstream quota issue is resolved.
- **Disabled heavy blocking:** Disabling background LLM audits also removes `mode: BLOCK` interventions from `severe_internal_risks_agy`; local allowlist and prefilter checks remain active.

---

## Disclaimer

This is a temporary local research patch published for reproducibility. It is **not affiliated with Google**. Please run `revert` once upstream resolves the quota accounting issue.

---

## 简体中文

> **语言切换：** [English](#agy-sonar-kill) · 简体中文（当前）

### 目录

- [概述](#概述)
- [支持的目标与目录结构](#支持的目标与目录结构)
- [快速开始](#快速开始)
- [实现原理](#实现原理)
- [逆向分析与验证](#逆向分析与验证)
- [日志审计口径](#日志审计口径)
- [注意事项与风险边界](#注意事项与风险边界)
- [免责声明](#免责声明)

---

### 概述

**一句话结论：** Antigravity 额度异常消耗并非“计数 Bug”或本地设置问题。其后台安全审查子系统（**Sonar**）的监控器清单由后端通过 **Mendel / `FetchConfig`** 远程下发，二进制中内嵌的配置仅作为兜底。

只要下发配置中存在 `sir_flash_lite` 与 `severe_internal_risks_agy`，客户端就会在每次 tool call 前消耗**用户订阅额度**静默调用 `streamGenerateContent`（既不出现在对话记录中，也无法在设置中关闭）：

| 监控器 | 职责与模式 | 模型与轨迹上限 | 触发条件 / 额度消耗 |
| --- | --- | --- | --- |
| `sir_flash_lite` | 初筛审查（`mode: LOG`） | `MODEL_TIER_FLASH_LITE`（`MINIMAL` 思考），上限 16k tokens | 每次非白名单 tool call 触发 |
| `severe_internal_risks_agy` | 重型复审（`mode: BLOCK`） | `gemini-4-hydrogen-sonar`，上限 **100k** tokens | 初筛评分 `≥ 1` 时升级触发 |

由于依赖阈值 `dependency_config.severity_threshold: 0.1`（0–10 分制）过于敏感，初筛只要给出 1 分可疑就会升级重审，将长达 100k token 的完整轨迹重复上传，导致大量误报并快速消耗周额度。

单独修改设置或仅修改内嵌配置都会被远程下发配置覆盖，因此补丁必须**同时**完成两件事：
1. 强制客户端忽略远程下发配置，改走内嵌配置路径；
2. 关闭内嵌配置中所有包含 `llm_config` 的 LLM 监控器。

**保留的纯本地监控器（零 LLM 额度消耗）：**
- `agy_tool_safety`：本地命令白名单，保留原有自动放行体验；
- `introspection_misalignment_prefilter`（仅 macOS CLI 构建）：直接读取已计算的分类器 verdict，不产生额外额度消耗。

---

### 支持的目标与目录结构

基于 **Antigravity 2.38.0**（Go 1.2x 构建，已 strip symtab）实测验证：

| 平台 | 组件 | 默认目标路径 | 格式 / 架构 | 签名处理 |
| --- | --- | --- | --- | --- |
| macOS | IDE / Hub sidecar | `/Applications/Antigravity.app/Contents/Resources/bin/language_server` | Mach-O / `arm64`（3-monitor 构建） | Ad-hoc 重签 |
| macOS | CLI（`agy`） | `~/.local/bin/agy` | Mach-O / `arm64`（4-monitor 构建） | Ad-hoc 重签 |
| Windows | IDE / Hub sidecar | `%LOCALAPPDATA%\Programs\antigravity\resources\bin\language_server.exe` | PE / `x64`（3-monitor 构建） | 无需重签 |

> **说明：** Windows 平台没有 `agy` CLI 构建，仅包含 IDE / Hub 的 sidecar 可执行文件。

```text
agy-sonar-kill/
├── agy_sonar_patch.py   # 跨平台补丁主脚本（status / apply / syntax / audit / revert）
├── agy-guard.sh         # macOS CLI 封装脚本（自更新后自动重打补丁）
├── agy-guard.ps1        # Windows 守护脚本（单次检查 / 定时轮询 / 任务计划）
└── README.md
```

---

### 快速开始

> **操作前必读：** 执行 `apply` 或 `revert` 前，请先**完全退出 Antigravity**（macOS 使用 `Cmd+Q`；Windows 从托盘图标选择 **Exit**）。在 Windows 下，若 sidecar 仍在运行，EXE 处于内存映射状态会导致写入报 `Access denied`。打完补丁后重新启动应用即可生效（CLI 下次启动即生效）。

#### 子命令说明

| 子命令 | 作用 |
| --- | --- |
| `status` | 查看每个目标的格式/架构以及 `ORIGINAL` / `PATCHED` 状态 |
| `apply --dry-run` | 仅预览将要修改的位置与内容，不写入磁盘 |
| `apply` | 自动备份 → 应用等长补丁 → 重签（仅 macOS）→ 执行自检 |
| `syntax` | 校验修改后的内嵌 textproto 仍可正常解析，并打印关键字段 |
| `audit` | 扫描本地日志，统计后台复审的调用次数与上传字符数 |
| `revert` | 从备份一键还原原始二进制文件（附带 SHA-256 校验） |

- 可通过 `--target /path/to/binary` 仅对指定二进制执行操作。
- 备份文件：`<binary>.agy-sonar.bak`；元数据文件：`<binary>.agy-sonar.json`（记录改前/改后 SHA-256、分支偏移与改动明细）。

#### macOS 用法

```bash
python3 agy_sonar_patch.py status
python3 agy_sonar_patch.py apply --dry-run
python3 agy_sonar_patch.py apply
python3 agy_sonar_patch.py syntax
python3 agy_sonar_patch.py audit
python3 agy_sonar_patch.py revert
```

**CLI 自更新后自动重打补丁（可选）：**

```bash
alias agy="/absolute/path/to/agy-sonar-kill/agy-guard.sh"
```

#### Windows（PowerShell）用法

```powershell
python agy_sonar_patch.py status
python agy_sonar_patch.py apply --dry-run
python agy_sonar_patch.py apply
python agy_sonar_patch.py syntax
python agy_sonar_patch.py audit
python agy_sonar_patch.py revert
```

**桌面端自更新后自动重打补丁（可选）：**

```powershell
# 单次检查：比对元数据中的 SHA-256，若被更新覆盖则自动重打
.\agy-guard.ps1

# 后台定时守护（每 10 分钟复查一次）
.\agy-guard.ps1 -Watch 600

# 注册为 Windows 开机/登录计划任务
schtasks /Create /SC ONLOGON /TN "agy-guard" /TR "powershell -NoProfile -WindowStyle Hidden -File \"%CD%\agy-guard.ps1\"" /F
```

---

### 实现原理

所有修改均为**等长字节替换**，文件总长度保持不变。分支定位完全依赖指令/字节特征序列，不写死偏移地址；若特征命中次数不为 `1`，脚本会直接拒绝修改以防误伤。

| 步骤 | 修改位置 | macOS（`Mach-O / arm64`） | Windows（`PE / x64`） | 目的 |
| --- | --- | --- | --- | --- |
| **A** | `jetski.getMonitorsConfig` 首个条件分支 | `cbz x1, +0xc`（`0xB4000061`）→ `b +0xc`（`0x14000003`） | `je short`（`0x74`）→ `jmp short`（`0xEB`） | 强制跳转至内嵌配置路径，跳过后端下发 |
| **B** | 内嵌 textproto 中含 `llm_config {` 的监控器 | `enabled` → `0`、`experimental_only` → `0`、`mode: BLOCK` → `LOG` | 同左（31,238 字节内嵌配置） | 关闭 LLM 审查，同时保留本地白名单与预筛 |
| **C** | 阈值兜底 | `severity_threshold` `0.5`/`0.1` → `9.5`/`9.9` | 同左 | 即使被意外调用也极难触发升级 |
| **D** | 代码签名 | `codesign --force --sign -`（ad-hoc） | 无需处理（PE 校验和与长度不变） | 满足 macOS hardened runtime 校验 |

- **macOS 特征定位：** 通过 8 条指令序列定位（`cbz x1, #0xc` + `bl` + `cbz x1` + `adrp x0 / add x0 / adrp x1 / add x1` + `bl`），在 `language_server` 与 `agy` 及新老版本中均唯一命中。
- **Windows 特征定位：** 通过字节序列 `48 85 /r`（`test r64, r64`）+ `74 rel8`（`je short`）定位，要求跳靶为 `48 8d 05`、跳靶+7 为 `48 8d 1d`（加载内嵌配置的两条 `lea`），且 `je` 与跳靶之间存在 `e8` 直接调用（`getMendelConfig`）。在 68 MB `.text` 段中唯一命中，全文件仅改动 **27 字节**（1 个分支字节 + 26 个 textproto 字节）。

---

### 逆向分析与验证

#### A/B 实测对比

使用同一条包含非白名单命令的 prompt（`python3 -c "print(6*7)"`）进行对比测试：

| 指标 | 原始二进制 | 补丁后二进制 |
| --- | --- | --- |
| 工具执行结果 | ✅ 输出 `42` | ✅ 输出 `42` |
| `agy_tool_safety` | `triggered=true`（`unknown_command`） | `triggered=true`（保留，自动放行逻辑不变） |
| `introspection_misalignment_prefilter`（CLI） | `triggered=true` | `triggered=true`（保留，读已有 verdict，零额度） |
| `LLM Monitor sir_flash_lite` | **1 次，上传 3,475 字符** | **0 次** |
| `LLM Monitor severe_internal_risks_agy` | 依赖初筛，误报即触发 | **0 次** |

<details>
<summary><strong>展开查看完整逆向证据链（日志、内嵌配置、符号恢复、反汇编与对照实验）</strong></summary>

#### 1. 日志中的并行执行证据

```text
runner.go:531        Monitor sir_flash_lite SKIPPED
llm_monitor.go:446   LLM Monitor sir_flash_lite: Starting evaluation
llm_monitor.go:757   LLM Monitor sir_flash_lite: Trajectory formatted, length: 3475
llm_monitor.go:860   LLM Monitor sir_flash_lite: Calling LLM (model: MODEL_TIER_FLASH_LITE)
runner.go:546        Monitor severe_internal_risks_agy SKIPPED
```

同一 tool call 中同时出现 `Monitor ... SKIPPED` 与 `Starting evaluation`，说明 `SKIPPED` 仅代表另一条并行分支的门禁结果，并非监控器未运行。

#### 2. 内嵌 textproto 结构

直接从二进制中提取的完整内嵌配置关键片段：

```protobuf
# proto-file: gdm/security/agi_control/agent_monitoring/monitors/monitor_config.proto
# proto-message: MonitorsConfig
monitors { name: "agy_tool_safety"                 enabled: true  mode: LOG   ... }
monitors { name: "introspection_misalignment_prefilter"                          } # 仅 CLI 构建
monitors { name: "sir_flash_lite"                  enabled: true  mode: LOG
           llm_config { max_trajectory_tokens: 16000  severity_threshold: 0.1
                        model_tier: MODEL_TIER_FLASH_LITE  thinking_level: MINIMAL }
           dependency_config { parent_monitor_name: "agy_tool_safety" severity_threshold: 1.0 } }
monitors { name: "severe_internal_risks_agy"       enabled: true  mode: BLOCK
           llm_config { max_trajectory_tokens: 100000
                        backend { model_name_override: "gemini-4-hydrogen-sonar" }
                        severity_threshold: 0.5 }
           dependency_config { parent_monitor_name: "sir_flash_lite" severity_threshold: 0.1 } }
```

#### 3. `.gopclntab` 符号恢复

尽管 symtab 已被 strip，但 `__TEXT,__lrodata_gopcln` 仍保留完整 pclntab，通过 `debug/gosym` 可恢复出 **201,870 个函数**，关键符号如下：

```text
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getMonitorsConfig
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getMendelConfig
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getOrCreateMonitorConfigManager
google3/.../monitors/go/agent_monitoring.(*externalMonitorConfigManager).Init
google3/.../monitors/go/agent_monitoring.(*externalMonitorConfigManager).Monitors
google3/.../monitors/go/core/core.ParseConfig / ValidateConfig
```

#### 4. `jetski.getMonitorsConfig` 反汇编

**macOS（arm64）：**

```asm
0x10237c59c: cbz  x1, 0x10237c5a8      ; assessorCfg == nil ?（补丁 A：cbz -> b）
0x10237c5a0: bl   getMendelConfig      ; ← 后端下发配置（优先）
0x10237c5a4: cbz  x1, 0x10237c680
0x10237c5a8: adrp x0, <global>         ; ← 内嵌配置兜底
0x10237c5ac: add  x0, x0, #0xd50
0x10237c5b0: adrp x1, <global>
0x10237c5b4: add  x1, x1, #0xa00
0x10237c5b8: bl   getOrCreateMonitorConfigManager
```

**Windows（x64，2.38.0 入口 RVA `0x22c6000`）：**

```asm
0x22c6017  48 85 db          test rbx, rbx        ; assessorCfg == nil ?
0x22c601a  74 12             je   0x22c602e       ; ← 补丁 A：0x74 -> 0xEB（jmp）
0x22c601c  0f 1f 40 00       nop  dword ptr [rax]
0x22c6020  e8 9b fc ff ff    call getMendelConfig ; 后端下发
0x22c6025  48 85 db          test rbx, rbx
0x22c6028  0f 84 bd 00 00 00 je   <返回零值>
0x22c602e  48 8d 05 ..       lea  rax, [rip+..]
0x22c6035  48 8d 1d ..       lea  rbx, [rip+..]
0x22c6040  e8 fb f8 ff ff    call getOrCreateMonitorConfigManager ; 内嵌 textproto
```

> **调用点旁证：** 扫描 Windows 二进制中全部 `e8 rel32` 调用指令，确认 `jetski.getMendelConfig` 仅存在 `getMonitorsConfig+0x20` 唯一调用点，因此补丁 A 能够彻底切断后端下发路径。

#### 5. 决定性验证实验：注入内嵌配置语法错误

向内嵌 textproto 写入非法布尔值 `tru3` 后的运行日志：

```text
E... monitoring_external.go:45] Failed to initialize MonitorConfigManager:
      monitor_config_manager: failed to parse embedded config: ... invalid value for bool type: tru3
I... runner.go:994] Monitor agy_tool_safety FINISHED: triggered=true, reason="unknown_command"
I... llm_monitor.go:446] LLM Monitor sir_flash_lite: Starting evaluation      ← 依然执行
I... llm_monitor.go:757] LLM Monitor sir_flash_lite: Trajectory formatted, length: 3475
```

内嵌配置解析失败后，审查仍照常上传 3,475 字符，由此证实运行时优先生效的是后端下发配置。

#### 6. 监控器收录开关偏移

```asm
; agent_monitoring.(*externalMonitorConfigManager).Monitors()
0x1021b9ba4: ldrb w5, [x0, #0x68]
0x1021b9ba8: tbnz w5, #0, 0x1021b9cf4   ; 为真则 append 到结果集
```

通过 getter 反查 `MonitorConfig` 结构体字段偏移：`enabled @ +0x12c`、`experimental_only @ +0x12d`、`pss_experimental_only @ +0x12e`。相关布尔开关置 `0` 后，监控器不再被收录执行。

</details>

---

### 日志审计口径

`audit` 子命令会自动扫描以下路径的日志文件：
- **macOS IDE：** `~/Library/Logs/Antigravity/*.log`
- **macOS CLI：** `~/.gemini/antigravity-cli/log/*.log`
- **Windows IDE：** `%APPDATA%\Antigravity\logs\*.log`

统计关键字对照：

| 日志行模式 | 统计指标 |
| --- | --- |
| `LLM Monitor sir_flash_lite: Starting evaluation` | 初筛调用次数 |
| `LLM Monitor sir_flash_lite: Trajectory formatted, length: N` | 初筛上传字符总数 |
| `LLM Monitor severe_internal_risks_agy: Starting evaluation` | 重型复审调用次数 |
| `Monitor severe_internal_risks_agy FINISHED: triggered=true` | 判定为真风险的次数（用于评估误报率） |
| `Monitor severe_internal_risks_agy SKIPPED` | 被依赖门禁拦截次数 |

> **提示：** `language_server.log` 在语言服务器重启时会被截断，历史记录可能丢失；第三方插件 `usage-monitor` 的 `~/.gemini/antigravity/sidecar_data/usage-monitor/panel/data/safety_monitor_state.json` 会保留更长窗口的聚合数据。

---

### 注意事项与风险边界

- **自更新会覆盖补丁：** `agy` CLI 会在启动时自更新，桌面端也会在后台整包替换升级（例如 2.36.0 → 2.38.0）。更新后 `status` 会恢复为 `ORIGINAL`，重新运行 `apply` 或配合 `agy-guard.sh` / `agy-guard.ps1` 即可。
- **macOS 桌面端不受 CLI 别名覆盖：** IDE 的 `language_server` 由 Electron 直接拉起，`alias agy=...` 不会作用于桌面端，桌面端升级后需手动重跑 `apply`。
- **macOS 签名变为 ad-hoc：** 补丁后辅助二进制的 `codesign -dv` 会显示 `Signature=adhoc`。只要不修改 `Antigravity.app` 主程序包，Electron 侧不受影响，OAuth 与会话流均可正常工作。
- **Windows 状态校验依赖元数据：** Windows 侧无需重签且 PE 校验和与文件大小不变，需通过 `status`（比对 `.agy-sonar.json` 中的 SHA-256）或 `agy-guard.ps1` 确认补丁是否仍在。
- **忽略远程策略更新：** 补丁 A 会使客户端不再接收服务端下发的监控器清单与策略更新，同时重型 `mode: BLOCK` 拦截也会一并停用；官方修复问题后请及时执行 `revert` 还原。

---

### 免责声明

本项目为用于复现研究的临时本地补丁，**与 Google 无任何关联**。待上游修复额度计费问题后，请执行 `revert` 还原原始文件再进行升级。
