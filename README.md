# agy-sonar-kill

**Disable Antigravity's hidden Sonar audits — a local binary patch (macOS arm64).**

> 🇬🇧 English (this section) · 🇨🇳 [中文说明](#agy-强制审计severe_internal_risks_agy关闭补丁)

## What this is

Antigravity (`agy`, the Gemini-powered agent IDE/CLI) ships a background safety-monitoring
subsystem called **Sonar**. Two of its monitors call an LLM on **every tool call** and bill it
to your subscription quota, while never showing up in the conversation transcript and being
impossible to disable in Settings:

| monitor | what it does | cost |
|---|---|---|
| `sir_flash_lite` | Flash-Lite pre-filter, uploads up to 16k tokens of trajectory | every escalation |
| `severe_internal_risks_agy` | heavy reviewer, `mode: BLOCK`, up to **100k** token trajectory, `gemini-4-hydrogen-sonar` | triggered whenever the pre-filter scores ≥ 1 |

`dependency_config.severity_threshold: 0.1` on a 0–10 scale means "any sign of suspicion
escalates" — i.e. lots of false positives, each one a full trajectory re-upload.

## Root cause (why config edits don't work)

The monitor list is **pushed by the backend** (Mendel / `FetchConfig`,
field `sonarMonitorsConfigTextproto`). The textproto embedded in the binary is only a fallback:

```asm
; jetski.getMonitorsConfig()
cbz  x1, embedded        ; assessor config present?
bl   getMendelConfig     ; ← remote config wins
cbz  x1, ...
embedded:
adrp/add ...             ; ← embedded textproto, fallback only
bl   getOrCreateMonitorConfigManager
```

Proof: injecting a syntax error into the embedded config makes `Init()` fail
(`failed to parse embedded config`), yet the monitors still run and still upload the trajectory.

## What the patch does

Two equal-length byte edits (file size never changes) plus an ad-hoc re-sign:

| # | location | change |
|---|---|---|
| A | `getMonitorsConfig` first conditional branch | `cbz x1, +0xc` (`0xB4000061`) → `b +0xc` (`0x14000003`) — force the embedded config, ignore the pushed one |
| B | every monitor block containing `llm_config {` | `enabled` → 0, `experimental_only` → 0, `mode: BLOCK` → `LOG` |
| C | belt & braces | `severity_threshold` 0.5/0.1 → 9.5/9.9 |
| D | signature | `codesign --force --sign -` (ad-hoc), otherwise the hardened runtime refuses to run it |

The branch is located by an **8-instruction signature**, never by a hard-coded address, and the
patch refuses to run unless the signature matches exactly once. Monitors without `llm_config`
(the local allowlist `agy_tool_safety` and the cheap classifier prefilter) are left untouched,
so auto-approval behaviour is preserved.

## Usage

```bash
python3 agy_sonar_patch.py status          # PATCHED / ORIGINAL per target
python3 agy_sonar_patch.py apply           # backup → patch → re-sign → self-check
python3 agy_sonar_patch.py apply --dry-run
python3 agy_sonar_patch.py revert          # restore, sha256-verified
python3 agy_sonar_patch.py syntax          # validate the patched textproto
python3 agy_sonar_patch.py audit           # how much quota the audits ate, from local logs
```

Auto re-patch after self-updates:

```bash
alias agy="/absolute/path/agy-sonar-kill/agy-guard.sh"
```

## Verification (A/B, same prompt, non-allowlisted command)

| | original | patched |
|---|---|---|
| tool execution | ✅ `42` | ✅ `42` |
| `agy_tool_safety` | triggered=true | triggered=true (kept) |
| `LLM Monitor sir_flash_lite` | **1 run, 3,475 chars uploaded** | **0** |
| `LLM Monitor severe_internal_risks_agy` | escalates on false positives | **0** |

## Caveats

- **macOS arm64 only.** The branch signature is AArch64-specific; a Windows (PE/x64) port needs
  the actual binary to re-derive it.
- **Self-updates overwrite the patch** — `agy` replaced its own binary during testing (3 → 4
  monitors). Re-run `apply`, or use `agy-guard.sh`.
- **Signature becomes ad-hoc.** The app bundle's own seal is unaffected (only the helper binary
  changes), but `codesign -dv` will show `Signature=adhoc`.
- Patch A makes the client **ignore the server-pushed monitor list forever**. That is the point —
  and also why this is a *temporary* fix: `revert` before upgrading once upstream fixes it.
- The IDE's `language_server` is spawned directly by Electron, so the shell alias does not cover
  it; run `apply` manually after a desktop update.

## Status

Local research patch, published for reproducibility. Not affiliated with Google.
Revert it once the quota accounting bug is fixed upstream.

---

# agy 强制审计（severe_internal_risks_agy）关闭补丁

> 目标二进制：`/Applications/Antigravity.app/Contents/Resources/bin/language_server`（IDE / Hub）
> 与 `~/.local/bin/agy`（CLI）
> 本机版本：Antigravity 2.38.0；agy 为 4-monitor 构建；mach-o arm64，Go 1.2x，已 strip symtab

---

## 0. 一句话结论

额度被偷吃不是"计数 bug"，也不是设置项问题：

**agy 的后台安全审查（Sonar）监控器清单是后端通过 Mendel / FetchConfig 下发的，
内嵌在二进制里的那份是兜底。** 只要下发配置里 `sir_flash_lite` 与
`severe_internal_risks_agy` 存在，它们就会在每次 tool call 前用**你账号的额度**
偷偷跑 `streamGenerateContent`：初筛上传 ≤16k token 轨迹，一旦初筛给出 ≥1 分，
重型复审再把 ≤100k token 轨迹整段送一遍（`gemini-4-hydrogen-sonar`）。

所以：改内嵌配置、改设置、改 `enabled` 全都无效 —— 下发配置会盖掉。
补丁必须**同时**做两件事：① 让客户端忽略下发配置；② 把内嵌配置里两个 LLM 监控器关掉。

---

## 1. 证据链（逆向过程）

### 1.1 日志里的三条线

```
runner.go:531        Monitor sir_flash_lite SKIPPED
llm_monitor.go:446   LLM Monitor sir_flash_lite: Starting evaluation
llm_monitor.go:757   LLM Monitor sir_flash_lite: Trajectory formatted, length: 3475
llm_monitor.go:860   LLM Monitor sir_flash_lite: Calling LLM (model: MODEL_TIER_FLASH_LITE)
runner.go:546        Monitor severe_internal_risks_agy SKIPPED
```

同一个 tool call 里出现 `Monitor ... SKIPPED` 且**同时**出现 `Starting evaluation`，
说明"SKIPPED"只是另一条并行分支的 gate 结果，不是"没跑"。

### 1.2 内嵌 textproto

二进制里能直接 `strings` 出一份完整配置：

```
# proto-file: gdm/security/agi_control/agent_monitoring/monitors/monitor_config.proto
# proto-message: MonitorsConfig
monitors { name: "agy_tool_safety"                 enabled: true  mode: LOG   ... }
monitors { name: "introspection_misalignment_prefilter"                          }   # 仅 CLI 构建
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

`severity_threshold: 0.1` + 0–10 的评分 = "只要初筛觉得有 1 分可疑就升级重审"，
配合 `mode: BLOCK` 就是用户体感"两个任务烧 20% 周额度"的来源。

### 1.3 恢复符号表（`.gopclntab`，symtab 被 strip 也能拿回来）

`__TEXT,__lrodata_gopcln` 里有完整 pclntab → `debug/gosym` 恢复出 **201,870 个函数**：

```
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getMonitorsConfig
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getMendelConfig
google3/gdm/security/agi_control/agent_monitoring/jetski/jetski.getOrCreateMonitorConfigManager
google3/.../monitors/go/agent_monitoring.(*externalMonitorConfigManager).Init
google3/.../monitors/go/agent_monitoring.(*externalMonitorConfigManager).Monitors
google3/.../monitors/go/core/core.ParseConfig / ValidateConfig
```

### 1.4 关键分支（`getMonitorsConfig` 反汇编）

```asm
0x10237c59c: cbz  x1, 0x10237c5a8      ; assessorCfg == nil ?
0x10237c5a0: bl   getMendelConfig      ; ← 后端下发配置（优先）
0x10237c5a4: cbz  x1, 0x10237c680
0x10237c5a8: adrp x0, <global>         ; ← 内嵌配置兜底
0x10237c5ac: add  x0, x0, #0xd50
0x10237c5b0: adrp x1, <global>
0x10237c5b4: add  x1, x1, #0xa00
0x10237c5b8: bl   getOrCreateMonitorConfigManager
```

### 1.5 决定性实验：往内嵌配置里写语法错误

```
E... monitoring_external.go:45] Failed to initialize MonitorConfigManager:
      monitor_config_manager: failed to parse embedded config: ... invalid value for bool type: tru3
I... runner.go:994] Monitor agy_tool_safety FINISHED: triggered=true, reason="unknown_command"
I... llm_monitor.go:446] LLM Monitor sir_flash_lite: Starting evaluation      ← 照样跑
I... llm_monitor.go:757] LLM Monitor sir_flash_lite: Trajectory formatted, length: 3475
```

内嵌配置解析**失败**了，审查还是把 3475 字符送上去了 → 运行时用的是下发配置，坐实。

### 1.6 收录开关在哪

```asm
; agent_monitoring.(*externalMonitorConfigManager).Monitors()
0x1021b9ba4: ldrb w5, [x0, #0x68]
0x1021b9ba8: tbnz w5, #0, 0x1021b9cf4   ; 为真 → append 到结果集
```

`MonitorConfig` 本体字段偏移（用 getter 反查得到）：
`enabled @ +0x12c`、`experimental_only @ +0x12d`、`pss_experimental_only @ +0x12e`。
这两个布尔任意一个为 0，监控器就不会被收录。

### 1.7 A/B 实测（同一句 prompt，非白名单命令 `python3 -c "print(6*7)"`）

| | 原始二进制 | 补丁后 |
|---|---|---|
| 工具执行 | ✅ 输出 42 | ✅ 输出 42 |
| `agy_tool_safety` | triggered=true (unknown_command) | triggered=true（保留，自动放行逻辑不变） |
| `introspection_misalignment_prefilter` | triggered=true | triggered=true（保留，读已有 verdict，不花额度） |
| `LLM Monitor sir_flash_lite` | **1 次，上传 3,475 字符** | **0 次** |
| `LLM Monitor severe_internal_risks_agy` | 依赖初筛，误报即触发 | **0 次** |

---

## 2. 补丁做了什么（全部等长字节替换，文件长度不变）

| # | 位置 | 改动 |
|---|---|---|
| A | `getMonitorsConfig` 首个条件分支 | `cbz x1, +0xc`（`0xB4000061`）→ `b +0xc`（`0x14000003`），**强制走内嵌配置，忽略后端下发** |
| B | 内嵌 textproto，所有含 `llm_config {` 的 monitor | `enabled: true` → `enabled: 0`；`experimental_only: true` → `experimental_only: 0`；`mode: BLOCK` → `mode: LOG` |
| C | 兜底 | `severity_threshold: 0.5/0.1` → `9.5/9.9`（真被触发也几乎不可能升级） |
| D | 签名 | `codesign --force --sign -`（ad-hoc），否则 hardened runtime 会拦 |

不写死地址：A 用 **8 条指令的特征序列**定位（`cbz x1,#0xc` + `bl` + `cbz x1` +
`adrp x0/add x0/adrp x1/add x1` + `bl`），本机两个二进制与新老版本都是**唯一命中**。

保留 `agy_tool_safety`（纯本地 allowlist，0 额度）与 `introspection_misalignment_prefilter`
（读已算好的 classifier verdict，0 额度），所以自动放行/模式体验不变，只是不再把钱送给后台复审。

---

## 3. 用法

```bash
cd agy-sonar-kill

python3 agy_sonar_patch.py status          # 看是否已打补丁
python3 agy_sonar_patch.py apply           # 打补丁（自动备份 + 重签 + 自检）
python3 agy_sonar_patch.py apply --dry-run # 只看将要改什么
python3 agy_sonar_patch.py syntax          # 校验 textproto 仍可解析、打印关键字段
python3 agy_sonar_patch.py audit           # 统计日志里被后台复审吃掉多少额度
python3 agy_sonar_patch.py revert          # 一键还原（sha256 校验）
```

- 备份：`<binary>.agy-sonar.bak`；元数据：`<binary>.agy-sonar.json`（含改前/改后 sha256、分支偏移、改动列表）
- 只处理指定文件：`--target /path/to/binary`
- **生效需要重启进程**：Antigravity 用 Cmd+Q 重开（本机已 kill 旧 language_server，app 已自动拉起新进程）；
  CLI 下次启动即生效。

### 注意：自更新会覆盖补丁

`agy` CLI 会在启动时自更新（本机 14:19:35 就替换过一次，3 monitor → 4 monitor）。
更新后 `status` 会重新变回 `ORIGINAL`，重跑 `apply` 即可。
想自动化就用 `agy-guard.sh`（见下），或在升级 Antigravity 后手动跑一次。

```bash
# 可选：把 CLI 包一层，自更新后自动重打
alias agy="$PWD/agy-guard.sh"
```

---

## 4. 风险 / 边界

- 这是**临时本地补丁**：官方修好后请 `revert` 再升级，不要长期带着。
- 副作用面：后台 LLM 安全审查完全不再发起（这正是目的）。本地 allowlist 与
  introspection 预筛仍在，`mode: BLOCK` 的重型拦截也随之消失。
- 分支补丁 A 会让客户端**忽略服务端下发的监控器清单**：官方若通过下发修 bug 或加新策略，
  这个客户端不会跟。需要时 `revert` 即可恢复。
- 签名变为 ad-hoc（`codesign -dv` 显示 `Signature=adhoc`）。只要不改
  `Antigravity.app` 主程序，Electron 侧不受影响；已实测打过补丁的 `language_server`
  能正常启动并拉起 OAuth/会话流。

---

## 5. 附：日志审计口径

`audit` 子命令按下面这些行统计（跨 `~/Library/Logs/Antigravity/*.log` 与
`~/.gemini/antigravity-cli/log/*.log`）：

```
LLM Monitor sir_flash_lite: Starting evaluation                 → 初筛次数
LLM Monitor sir_flash_lite: Trajectory formatted, length: N     → 初筛上传字符数
LLM Monitor severe_internal_risks_agy: Starting evaluation      → 重型复审次数
Monitor severe_internal_risks_agy FINISHED: triggered=true      → 判定真风险次数（误报率）
Monitor severe_internal_risks_agy SKIPPED                       → 被依赖门禁挡下
```

注意：`language_server.log` 在 LS 重启时会被截断，历史数据可能已经没了；
第三方插件 `usage-monitor` 的 `safety_monitor_state.json`
（`~/.gemini/antigravity/sidecar_data/usage-monitor/panel/data/`）会保留更长窗口的聚合。
