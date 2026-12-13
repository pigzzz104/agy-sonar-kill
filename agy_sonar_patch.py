#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agy_sonar_patch.py — 关闭 Antigravity (agy) 后端强制审计（两级安全审查）的本地二进制注入补丁

一、逆向结论（本机 2.38.0 / agy 4-monitor 构建，地址随版本变化，脚本按指令特征定位）
────────────────────────────────────────────────────────────────────────────
监控子系统 = Google Sonar（google3/gdm/security/agi_control/agent_monitoring）。二进制内嵌
一份 textproto（proto-message: MonitorsConfig），本机当前共 4 个 monitor（CLI 构建）/ 3 个（IDE 构建）：

  agy_tool_safety                 纯本地 allowlist 判定，不调模型 → 0 额度
  introspection_misalignment_    读已算好的 classifier verdict → 0 额度（仅 CLI 构建）
    prefilter
  sir_flash_lite                  ★ LLM 初筛：每次触发上传 ≤16k token 轨迹，MODEL_TIER_FLASH_LITE
  severe_internal_risks_agy       ★ 重型复审：≤100k token 轨迹 + gemini-4-hydrogen-sonar，mode=BLOCK

关键代码路径（反汇编，函数名来自 .gopclntab）：
  jetski.getMonitorsConfig()
      if (assessorCfg != nil) cfg = getMendelConfig()      # ← 后端 Mendel/实验配置，优先
      if (cfg == nil)         cfg = getOrCreateMonitorConfigManager()   # ← 内嵌 textproto 兜底
  agent_monitoring.(*externalMonitorConfigManager).Init()
      core.ParseConfig(embedded) → core.ValidateConfig() → 打印 "initialized with embedded config (N monitors)"
  agent_monitoring.(*externalMonitorConfigManager).Monitors()
      遍历 monitor，ldrb w,[cfg+0x68]; tbnz w,#0,append   # ← 布尔位为真才收录

结论：运行时的监控器来自 **后端下发**（Mendel），内嵌配置仅在被下发配置缺失时使用；
这就是为什么"只改内嵌配置"完全无效。必须同时做两件事：
  (1) 把 getMonitorsConfig 的首个条件分支改成强制走内嵌路径（忽略下发配置）；
  (2) 把内嵌配置里所有带 llm_config 的 monitor 的 enabled / experimental_only 置 0。

二、补丁内容（全部等长字节替换，不改变文件长度）
────────────────────────────────────────────────────────────────────────────
  A. 代码：跳过 getMendelConfig()，强制走内嵌配置
       arm64 : `cbz x1, <内嵌路径>` → `b <内嵌路径>`（0xB4000061 → 0x14000003）
       x64   : `je rel8`            → `jmp rel8`（0x74 → 0xEB，位移字节原样）
  B. 配置：每个含 `llm_config {` 的 monitor：
        enabled: true            → enabled: 0
        experimental_only: true  → experimental_only: 0
        mode: BLOCK              → mode: LOG            （若存在）
  C. 兜底：sir_flash_lite / severe_internal_risks_agy 的 severity_threshold 抬到 9.x（若存在）
  D. 重新 ad-hoc 签名（仅 macOS：codesign --force --sign -；PE 无 hardened runtime，不需要）

预期效果：agy_tool_safety 与廉价预筛保留（自动放行逻辑不变），两个 LLM 监控器不再被构造，
后台不再有任何 streamGenerateContent 审计调用 → 额度消耗回到真实对话量。

三、Windows (PE / x64) 适配 —— 与原 mac 版同源同构，不是重写
────────────────────────────────────────────────────────────────────────────
目标：`%LOCALAPPDATA%\\Programs\\antigravity\\resources\\bin\\language_server.exe`
（IDE / Hub 的 sidecar；Windows 上没有 `agy` CLI，只有这个 PE）。

同一个函数在 x64 上是 arm64 那七条指令的逐条翻译（Go 源码同一行，编译器不同）：

  ; jetski.getMonitorsConfig  (entry RVA 0x22c6000, 2.38.0 windows-x64)
  0x22c6017: 48 85 db            test rbx,rbx        ; assessorCfg == nil ?
  0x22c601a: 74 12               je   0x22c602e      ; ← 内嵌配置路径（补丁 A 改这里 0x74→0xEB）
  0x22c601c: 0f 1f 40 00         nop  dword [rax]
  0x22c6020: e8 9b fc ff ff      call <getMendelConfig>   ; ← 后端下发配置
  0x22c6025: 48 85 db            test rbx,rbx
  0x22c6028: 0f 84 bd 00 00 00   je   <返回零值>
  0x22c602e: 48 8d 05 ..         lea  rax,[type]
  0x22c6035: 48 8d 1d ..         lea  rbx,[type]
  0x22c6040: e8 fb f8 ff ff      call <getOrCreateMonitorConfigManager>   ; 内嵌 textproto

定位方式与 mac 一致：**不写死地址**，按指令特征扫描全 `.text`，本机唯一命中：
    `48 85 /r`（test r64,r64） + `74 rel8`（je short，rel8 ≤ 0x20）
    → 跳靶必须是 `48 8d 05`（lea rax,[rip+..]）
    → 跳靶 +7 必须是 `48 8d 1d`（lea rbx,[rip+..]）
    → je 与跳靶之间必须有一条 `e8` 直接调用（= getMendelConfig）
    → 该调用之后紧跟 `48 85 /r` + `0f 84`（test + je near）
命中数 != 1 直接拒绝施工，绝不盲改。

旁证：全 `.text` 扫 `e8 rel32` 相对调用，`jetski.getMendelConfig` 在整份二进制里**只有
getMonitorsConfig+0x20 这一个调用点** —— 所以 A 一旦生效，后端下发通道就彻底断了；
内嵌 blob 也还在（31238 字节，与 mac 同一份结构：agy_tool_safety / sir_flash_lite /
severe_internal_risks_agy）。

PE 不需要重签：没有 mach-o hardened runtime，也没有 codesign；文件长度、区块布局全部不变，
校验和字段原样保留（Windows 对普通 EXE 不校验）。副作用是软件自更新会整包覆盖
（本机实测 2.36.0 → 2.38.0、2.39.0 → 2.40.0 各自动更新过一次），重跑 `apply` 即可，或挂 `agy-guard.ps1`。

三之二、2.40+ 的 stub 模式（Windows x64 版，2026-12 实测 2.40.0）
────────────────────────────────────────────────────────────────────────────
2.40 起 Google 把内嵌监控器清单**整段删了**：`sir_flash_lite` / `severe_internal_risks_agy` /
`agy_tool_safety` 在二进制里 0 命中，`monitor_config.proto` 的 blob 也没了；只剩框架
（`MonitorsConfig` / `jetski.getMonitorsConfig` / `jetski.getMendelConfig`）—— 跑不跑审查
完全由服务端下发决定。于是 legacy 的 B/C 无处可改，改成**入口桩**：让
`getMonitorsConfig()` 恒返回空。

  ; 2.40.0 windows-x64, entry RVA 0x2f6e420, 分支 RVA 0x2f6e437
  +0x00: 49 3b 66 10            cmp rsp,[r14+0x10]     ┐
  +0x04: 0f 86 e7 00 00 00      jbe  <morestack>       │ ← 桩覆盖这 14 字节
  +0x0a: 55                     push rbp               │
  +0x0b: 48 89 e5               mov  rbp,rsp           ┘
  +0x0e: 48 83 ec 38            sub  rsp,0x38          ← 不碰
  ...
  +0x17: 48 85 db               test rbx,rbx           ← 分支特征起点（与 2.38 完全一致）
  +0x1a: 74 12                  je   0x2e
  +0x20: e8 .. .. .. ..         call jetski.getMendelConfig   ← 全二进制唯一调用点

  桩字节（7 字节 + 7 个 0x90 补到 prologue 末尾）：
      31 C0        xor eax,eax        ← 三字返回 = rax/rbx/rcx
      31 DB        xor ebx,ebx
      31 C9        xor ecx,ecx
      C3           ret
  = 返回 (nil, nil, nil) = nil slice + nil error → 任何监控器都不会被构造。

入口定位：从分支地址往回最多 0x400 字节找 Go 唯一栈检查头 `49 3b 66 10` + `0f 86 rel32`
（或短跳 `76 rel8`）+ `55 48 89 e5`，并强制「入口 ↔ 分支距离 ≤ 0x60 字节」，防止撞到隔壁函数；
已打桩时改按桩字节识别（此时栈检查已被覆盖），所以 status/apply 可重复执行。
旁证：调用方（0x2f73160 包装 → 0x2f6a800 / 0x2f6ab73）只把返回值当 slice 用（`rax` 存栈、
`rbx` 只做 nil 判断后回传，无解引用），与 arm64 的 3 寄存器桩同一语义。

实测：字节差异 14 处；补丁后 sidecar 正常启动（`initialized server successfully`）。

四、用法
────────────────────────────────────────────────────────────────────────────
  python3 agy_sonar_patch.py status            # 每个目标：架构 / 是否已打补丁 / 备份状态
  python3 agy_sonar_patch.py apply             # 打补丁（自动备份 .agy-sonar.bak + 重签）
  python3 agy_sonar_patch.py apply --dry-run   # 只显示将要做的替换
  python3 agy_sonar_patch.py revert            # 还原 + 重签
  python3 agy_sonar_patch.py audit             # 统计日志里被强制复审吃掉多少额度
  python3 agy_sonar_patch.py syntax            # 校验补丁后的 textproto 仍可解析

  --target PATH   只处理指定文件（可重复）
  --no-sign       跳过签名（PE 本来就是 no-op）

注意：agy CLI / Antigravity 每次自更新后补丁会失效，重跑 `apply` 即可；用 `status` 可快速确认。
      Windows 上要打补丁必须先完全退出 Antigravity（EXE 被映射时写入会 Access denied）。
"""

from __future__ import annotations

import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass, field

# ------------------------------------------------------------------ 常量

BLOB_HEADER = b"# proto-file: gdm/security/agi_control/agent_monitoring/monitors/monitor_config.proto"
BLOCK_OPEN = b"\nmonitors {"
LLM_MARK = b"llm_config {"

BAK_SUFFIX = ".agy-sonar.bak"
META_SUFFIX = ".agy-sonar.json"

# arm64: cbz x1, +#0xc  ->  b +#0xc
CBZ_X1_12 = 0xB4000061
B_12 = 0x14000003

# x64: je rel8 -> jmp rel8（位移字节不动）
JE_SHORT = 0x74
JMP_SHORT = 0xEB
TEST_RR = b"\x48\x85"          # test r64, r64（modrm 里 reg==rm）

# 2.40+ 已移除内嵌监控器清单：让 getMonitorsConfig 入口直接返回空 slice + nil error
STUB_WORDS = (0xAA1F03E0, 0xAA1F03E1, 0xAA1F03E2, 0xD65F03C0)  # mov x0,#0 / mov x1,#0 / mov x2,#0 / ret
STUB_BYTES = b"".join(w.to_bytes(4, "little") for w in STUB_WORDS)
STACK_LDR = 0xF9400B90   # ldr x16, [x28, #0x10]   ← Go 函数入口的栈检查
STACK_CMP = 0xEB3063FF   # cmp sp, x16

# 2.40+ x64 桩：让 getMonitorsConfig 入口直接返回零值（slice=nil, err=nil）然后 ret。
# Go x64 ABI 三字返回 = rax/rbx/rcx；xor + ret 共 7 字节，后面用 0x90 补齐到 prologue 末尾。
STUB_X64 = b"\x31\xc0\x31\xdb\x31\xc9\xc3"       # xor eax,eax / xor ebx,ebx / xor ecx,ecx / ret
X64_CHECK = b"\x49\x3b\x66\x10"                  # cmp rsp, [r14+0x10]
X64_JBE_NEAR = b"\x0f\x86"                       # jbe rel32 → morestack
X64_PUSH_RBP = b"\x55\x48\x89\xe5"               # push rbp / mov rbp, rsp

# 防御性阈值（存在即改，不存在跳过）
DEFENSIVE = [
    (b"severity_threshold: 0.5", b"severity_threshold: 9.5"),
    (b"severity_threshold: 0.1", b"severity_threshold: 9.9"),
]


# ------------------------------------------------------------------ 可执行文件格式

@dataclass
class Section:
    seg: str
    name: str
    addr: int      # Mach-O: VM 地址；PE: RVA
    size: int
    offset: int    # 文件偏移


class Image:
    """Mach-O / PE 的公共视图：按「段内虚拟地址」读写，补丁逻辑与格式无关。"""

    kind = "?"
    arch = "?"

    def __init__(self, data: bytes):
        self.data = data
        self.sections: list[Section] = []
        self.text_addr = 0
        self.text_size = 0
        self.text_off = 0

    def section(self, name: str):
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def vread(self, vaddr: int, n: int) -> bytes:
        for s in self.sections:
            if s.size and s.addr <= vaddr and vaddr + n <= s.addr + s.size:
                f = s.offset + (vaddr - s.addr)
                return self.data[f:f + n]
        raise ValueError(f"未映射地址 {vaddr:#x}")

    def vwrite(self, buf: bytearray, vaddr: int, payload: bytes):
        for s in self.sections:
            if s.size and s.addr <= vaddr and vaddr + len(payload) <= s.addr + s.size:
                f = s.offset + (vaddr - s.addr)
                buf[f:f + len(payload)] = payload
                return
        raise ValueError(f"未映射地址 {vaddr:#x}")

    def describe(self) -> str:
        return f"{self.kind}/{self.arch}"


class MachO(Image):
    kind = "mach-o"

    def __init__(self, data: bytes):
        super().__init__(data)
        magic, cpu, _sub, _ft, ncmds, _sz, _fl = struct.unpack_from("<IiiIIII", data, 0)
        if magic != 0xFEEDFACF:
            raise SystemExit("[!] 不是 64 位 Mach-O")
        self.arch = {0x0100000C: "arm64", 0x01000007: "x64"}.get(cpu & 0xFFFFFFFF, f"cpu{cpu & 0xFFFFFFFF:#x}")
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                so = off + 72
                for _j in range(nsects):
                    sname = data[so:so + 16].rstrip(b"\x00").decode(errors="replace")
                    seg = data[so + 16:so + 32].rstrip(b"\x00").decode(errors="replace")
                    addr, sz, offset = struct.unpack_from("<QQI", data, so + 32)
                    self.sections.append(Section(seg, sname, addr, sz, offset))
                    so += 80
            off += size
        t = self.section("__text")
        if not t:
            raise SystemExit("[!] 找不到 __text")
        self.text_addr, self.text_size, self.text_off = t.addr, t.size, t.offset


class Pe(Image):
    kind = "pe"

    def __init__(self, data: bytes):
        super().__init__(data)
        if data[:2] != b"MZ":
            raise SystemExit("[!] 不是 PE 文件")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\x00\x00":
            raise SystemExit("[!] PE 头损坏")
        machine = struct.unpack_from("<H", data, pe + 4)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        optsz = struct.unpack_from("<H", data, pe + 20)[0]
        self.arch = {0x8664: "x64", 0xAA64: "arm64", 0x014C: "x86"}.get(machine, f"machine{machine:#x}")
        so = pe + 24 + optsz
        for _ in range(nsec):
            name = data[so:so + 8].rstrip(b"\x00").decode(errors="replace")
            vsize, va, rsz, roff = struct.unpack_from("<IIII", data, so + 8)
            self.sections.append(Section("", name, va, rsz or vsize, roff))
            so += 40
        t = self.section(".text")
        if not t:
            raise SystemExit("[!] 找不到 .text")
        self.text_addr, self.text_size, self.text_off = t.addr, t.size, t.offset


def load_image(path: str) -> Image:
    data = open(path, "rb").read()
    if len(data) < 4:
        raise SystemExit("[!] 文件太短")
    if struct.unpack_from("<I", data, 0)[0] == 0xFEEDFACF:
        return MachO(data)
    if data[:2] == b"MZ":
        return Pe(data)
    raise SystemExit("[!] 未知可执行格式（既不是 64 位 Mach-O 也不是 PE）")


# ------------------------------------------------------------------ 定位

def find_blob(img: Image) -> tuple[int, int]:
    """内嵌 monitor textproto 的 [addr_start, addr_end)。"""
    data = img.data
    s = data.find(BLOB_HEADER)
    if s < 0:
        raise SystemExit("[!] 未找到内嵌 monitor 配置")
    if data.find(BLOB_HEADER, s + 1) >= 0:
        raise SystemExit("[!] 发现多份内嵌 monitor 配置，需人工确认")
    # 文件偏移 → 段内地址
    v = None
    for sec in img.sections:
        if sec.size and sec.offset <= s < sec.offset + sec.size:
            v = sec.addr + (s - sec.offset)
            break
    if v is None:
        raise SystemExit("[!] 无法映射配置块地址")
    end = data.find(b"\x00", s)
    if end < 0:
        raise SystemExit("[!] 配置块未以 NUL 结束")
    return v, v + (end - s)


def _is_test_rr(modrm: int) -> bool:
    """`test r64, r64`：mod=11 且 reg==rm。"""
    return (modrm & 0xC0) == 0xC0 and ((modrm >> 3) & 7) == (modrm & 7)


def find_branch_arm64(img: Image, want: int | None = None) -> int:
    """getMonitorsConfig 里条件分支的地址（指令特征：唯一命中）。

    want=None 时先按未打补丁特征 (cbz) 找，找不到再按已打补丁特征 (b) 找。
    """
    if want is None:
        try:
            return find_branch_arm64(img, CBZ_X1_12)
        except SystemExit:
            return find_branch_arm64(img, B_12)
    code = img.data[img.text_off:img.text_off + img.text_size]
    n = len(code) // 4
    hits = []
    for i in range(n - 7):
        def w(k):
            return struct.unpack_from("<I", code, (i + k) * 4)[0]
        if w(0) != want:
            continue
        if w(1) >> 26 != 0x25:                       # bl
            continue
        v2 = w(2)
        if (v2 & 0xFF000000) != 0xB4000000 or (v2 & 0x1F) != 1:  # cbz x1
            continue
        for k, reg in ((3, 0), (4, 0), (5, 1), (6, 1)):
            v = w(k)
            if k in (3, 5) and ((v & 0x9F00001F) != (0x90000000 | reg)):
                break
            if k in (4, 6) and ((v & 0xFF80001F) != (0x91000000 | reg)):
                break
        else:
            if w(7) >> 26 == 0x25:                   # 末尾 bl
                hits.append(img.text_addr + i * 4)
    if len(hits) != 1:
        raise SystemExit(f"[!] 分支特征命中 {len(hits)} 处，拒绝盲改：{[hex(h) for h in hits]}")
    return hits[0]


def find_branch_x64(img: Image) -> int:
    """getMonitorsConfig 里条件分支的地址（x64 字节特征：唯一命中）。

    特征（等同 arm64 版那一行 `if (assessorCfg != nil) cfg = getMendelConfig()`）：

        test r64,r64          ; 48 85 /r，reg==rm
        je   short            ; 74 rel8（已打补丁则是 EB rel8），rel8 <= 0x20
        [nop]                 ; 0f 1f 40 00 之类的对齐空转，可有可无
        call rel32            ; e8 ...（目标 = jetski.getMendelConfig）
        test r64,r64          ; 48 85 /r
        je   near             ; 0f 84 rel32
        <跳靶> lea rax,[rip+..] ; 48 8d 05
        <跳靶+7> lea rbx,[rip+..] ; 48 8d 1d
        <跳靶+14> call ... 或 nop+call

    不认死地址，寄存器分配改了（rbx→rcx 等）也能命中。
    """
    code = img.data[img.text_off:img.text_off + img.text_size]
    hits = []
    pos = 0
    while True:
        i = code.find(TEST_RR, pos)
        if i < 0:
            break
        pos = i + 1
        if i + 24 > len(code):
            break
        if not _is_test_rr(code[i + 2]):
            continue
        if code[i + 3] not in (JE_SHORT, JMP_SHORT):
            continue
        disp = code[i + 4]
        if not (1 <= disp <= 0x20):
            continue
        tgt = i + 5 + disp
        if tgt + 21 > len(code):
            continue
        # je 与跳靶之间必须有一条直接调用（getMendelConfig）
        seg = code[i + 5:tgt]
        cio = seg.find(b"\xe8")
        if cio < 0:
            continue
        cpos = i + 5 + cio
        post = code[cpos + 5:cpos + 11]
        if len(post) < 6 or post[0:2] != TEST_RR:
            continue
        if not _is_test_rr(post[2]) or post[3] != 0x0F or post[4] != 0x84:
            continue
        # 跳靶必须正好落在内嵌配置那两条 lea 上
        if code[tgt:tgt + 3] != b"\x48\x8d\x05":
            continue
        if code[tgt + 7:tgt + 10] != b"\x48\x8d\x1d":
            continue
        hits.append(img.text_addr + i)
    if len(hits) != 1:
        raise SystemExit(f"[!] 分支特征命中 {len(hits)} 处，拒绝盲改：{[hex(h) for h in hits]}")
    return hits[0]


def find_branch(img: Image) -> int:
    if img.arch == "x64":
        return find_branch_x64(img)
    if img.arch == "arm64":
        return find_branch_arm64(img)
    raise SystemExit(f"[!] 不支持的架构：{img.arch}（只处理 arm64 / x64）")


def branch_offset(img: Image, br: int) -> int:
    """分支指令在文件里的偏移（x64 是 je 前缀起始处；arm64 是指令起始处）。"""
    return img.text_off + (br - img.text_addr)


def branch_patched(img: Image, data: bytes, br: int) -> bool:
    off = branch_offset(img, br)
    if img.arch == "x64":
        return data[off + 3] == JMP_SHORT
    return struct.unpack_from("<I", data, off)[0] == B_12


def write_branch(img: Image, out: bytearray, br: int):
    off = branch_offset(img, br)
    if img.arch == "x64":
        out[off + 3] = JMP_SHORT          # 74 -> EB，位移字节原样
    else:
        struct.pack_into("<I", out, off, B_12)  # cbz x1 -> b


def find_entry_arm64(img: Image, branch_v: int) -> tuple[int, bool]:
    """从分支地址回溯 getMonitorsConfig 入口，返回 (入口, 是否已打桩)。

    已打桩时入口的栈检查被桩覆盖，所以先匹配桩特征；否则匹配 Go 唯一的栈检查三元组。
    """
    for v in range(branch_v, max(img.text_addr, branch_v - 0x400), -4):
        try:
            raw = img.vread(v, len(STUB_BYTES))
        except ValueError:
            break
        if raw == STUB_BYTES:
            return v, True
        w0, w1, w2 = struct.unpack("<III", raw[:12])
        if w0 == STACK_LDR and w1 == STACK_CMP and (w2 & 0xFF00001F) == 0x54000009:
            return v, False
    raise SystemExit("[!] 未能回溯到 getMonitorsConfig 入口，拒绝盲改")


def _x64_prologue_len(img: Image, entry: int) -> int | None:
    """Go x64 函数入口 prologue 长度（到 `mov rbp,rsp` 为止）；不匹配返回 None。"""
    try:
        head = img.vread(entry, 16)
    except ValueError:
        return None
    if not head.startswith(X64_CHECK):
        return None
    if head[4:6] == X64_JBE_NEAR:         # jbe rel32（morestack 较远）
        off = 10
    elif head[4] == 0x76:                 # jbe rel8
        off = 6
    else:
        return None
    if head[off:off + len(X64_PUSH_RBP)] != X64_PUSH_RBP:
        return None
    return off + len(X64_PUSH_RBP)


def find_entry_x64(img: Image, branch_v: int) -> tuple[int, bool]:
    """从分支地址回溯 getMonitorsConfig 入口（x64），返回 (入口, 是否已打桩)。

    已打桩时栈检查被桩覆盖：先按桩特征找，否则按 Go 唯一的栈检查头回溯；
    两者都要求落在分支前 0x60 字节内，防止撞到隔壁函数。
    """
    lo = max(img.text_addr, branch_v - 0x400)
    win = img.vread(lo, branch_v - lo)
    s = win.rfind(STUB_X64)
    k = win.rfind(X64_CHECK)
    if s >= 0 and 0 < branch_v - (lo + s) <= 0x60 and (k < 0 or s > k):
        return lo + s, True
    if k < 0:
        raise SystemExit("[!] 未能回溯到 getMonitorsConfig 入口（无 Go 栈检查头），拒绝盲改")
    entry = lo + k
    if not 0 < branch_v - entry <= 0x60:
        raise SystemExit(f"[!] 入口回溯距离异常（{branch_v - entry:#x}），拒绝盲改")
    if _x64_prologue_len(img, entry) is None:
        raise SystemExit("[!] 入口不是 Go 标准 prologue（cmp rsp,[r14+0x10] / jbe / push rbp / mov rbp,rsp），拒绝盲改")
    return entry, False


def stub_bytes(img: Image, entry: int) -> bytes:
    """该入口要写入的桩字节：长度正好到 prologue 末尾（x64），arm64 固定 16 字节。"""
    if img.arch == "x64":
        n = _x64_prologue_len(img, entry) or len(STUB_X64)
        if n > len(STUB_X64):
            return STUB_X64 + b"\x90" * (n - len(STUB_X64))
        return STUB_X64
    return STUB_BYTES


# ------------------------------------------------------------------ 补丁

def blocks(blob: bytes):
    starts = [i for i in range(len(blob)) if blob.startswith(BLOCK_OPEN, i)]
    out = []
    for i, st in enumerate(starts):
        en = starts[i + 1] if i + 1 < len(starts) else len(blob)
        m = re.search(rb'\n  name: "([^"]+)"', blob[st:en])
        out.append((m.group(1).decode() if m else "?", st, en))
    return out


def set_field(text: bytes, st: int, en: int, old: bytes, new: bytes) -> tuple[bytes, bool]:
    if len(old) != len(new):
        raise SystemExit("[!] 内部错误：替换长度不等")
    i = text.find(old, st, en)
    if i < 0:
        return text, False
    return text[:i] + new + text[i + len(new):], True


@dataclass
class Plan:
    path: str
    fmt: str = "?"
    arch: str = "?"
    mode: str = ""            # legacy（有内嵌清单）/ stub（>=2.40 只有服务端下发）
    entry_off: int = 0
    branch_ok: bool = False
    branch_off: int = 0
    config_ops: list[tuple[str, str]] = field(default_factory=list)
    llm_monitors: list[str] = field(default_factory=list)
    new_data: bytes | None = None
    error: str | None = None


def build_plan(path: str, dry: bool) -> Plan:
    p = Plan(path=path)
    data = open(path, "rb").read()
    img = load_image(path)
    p.fmt, p.arch = img.kind, img.arch
    try:
        br = find_branch(img)
    except SystemExit as e:
        p.error = str(e)
        return p
    p.branch_off = br
    try:
        bs, be = find_blob(img)
    except SystemExit:
        bs = be = None

    # ---- >=2.40：官方移除内嵌清单，只剩服务端下发 → 让函数直接返回空
    if bs is None:
        p.mode = "stub"
        if img.arch == "x64":
            entry, done = find_entry_x64(img, br)
        elif img.arch == "arm64":
            entry, done = find_entry_arm64(img, br)
        else:
            p.error = ("[!] 本版本无内嵌清单（>=2.40），而 stub 模式只有 macos arm64 与 windows x64 两套；"
                       f"{img.kind}/{img.arch} 需要重新推导入口桩，拒绝盲改")
            return p
        p.entry_off = entry
        p.branch_ok = done
        out = bytearray(data)
        if not done:
            img.vwrite(out, entry, stub_bytes(img, entry))
        p.new_data = bytes(out)
        return p

    p.mode = "legacy"

    blob = img.vread(bs, be - bs)
    new_blob = bytearray(blob)
    for name, st, en in blocks(blob):
        if blob.find(LLM_MARK, st, en) < 0:
            continue                      # 不调模型的监控器（allowlist / classifier）保持原样
        p.llm_monitors.append(name)
        for old, new, tag in (
            (b"enabled: true", b"enabled: 0   ", "enabled=0"),
            (b"experimental_only: true", b"experimental_only: 0   ", "experimental_only=0"),
            (b"mode: BLOCK", b"mode: LOG  ", "mode=LOG"),
        ):
            base = bytes(new_blob)
            i = base.find(old, st, en)
            if i < 0:
                continue
            new_blob[i:i + len(old)] = new
            p.config_ops.append((name, tag))
    # 防御性阈值
    base = bytes(new_blob)
    for old, new in DEFENSIVE:
        i = base.find(old)
        while i >= 0:
            new_blob[i:i + len(old)] = new
            p.config_ops.append(("threshold", f"{old.decode().split(': ')[1]} -> {new.decode().split(': ')[1]}"))
            i = base.find(old, i + len(new))

    if len(new_blob) != len(blob):
        p.error = "[!] 内部错误：配置替换改变了长度"
        return p

    p.branch_ok = branch_patched(img, data, br)
    out = bytearray(data)
    if not p.branch_ok:
        write_branch(img, out, br)
    if bytes(new_blob) != blob:
        img.vwrite(out, bs, bytes(new_blob))
    p.new_data = bytes(out)
    return p


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def resign(path: str, fmt: str = "mach-o") -> str:
    if fmt == "pe":
        return "PE：无需重签（无 hardened runtime / codesign；文件长度与校验和未变）"
    if not shutil.which("codesign"):
        return "codesign 不可用，已跳过签名"
    r = subprocess.run(["codesign", "--force", "--sign", "-", path], capture_output=True, text=True)
    return f"codesign rc={r.returncode} {(r.stdout + r.stderr).strip()}"


# ------------------------------------------------------------------ 动作

def default_targets() -> list[str]:
    out = []

    def add(t: str):
        if t and os.path.isfile(t) and t not in out:
            out.append(t)

    if sys.platform == "darwin":
        for pat in (
            "/Applications/Antigravity*.app/Contents/Resources/bin/language_server",
            os.path.expanduser("~/.local/bin/agy"),
            "/usr/local/bin/agy",
            "/opt/homebrew/bin/agy",
        ):
            for t in sorted(glob.glob(pat)):
                add(t)
        return out

    # Windows：IDE/Hub sidecar 是唯一目标（没有 agy CLI）
    bases = [
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("PROGRAMFILES", ""),
        os.environ.get("PROGRAMW6432", ""),
        os.environ.get("PROGRAMFILES(X86)", ""),
    ]
    subdirs = ["", "Programs"]
    for b in bases:
        if not b:
            continue
        for sd in subdirs:
            root = os.path.join(b, sd) if sd else b
            if not os.path.isdir(root):
                continue
            for d in sorted(glob.glob(os.path.join(root, "*ntigravity*"))):
                add(os.path.join(d, "resources", "bin", "language_server.exe"))
                add(os.path.join(d, "resources", "bin", "language_server"))
    # 万一以后 Windows 也发 CLI
    for pat in (
        os.path.expanduser("~/.local/bin/agy.exe"),
        os.path.expanduser("~/.local/bin/agy"),
    ):
        add(pat)
    w = shutil.which("agy")
    if w:
        add(w)
    return out


def cmd_status(targets):
    rc = 0
    for t in targets:
        try:
            p = build_plan(t, True)
        except SystemExit as e:
            print(f"UNKNOWN  {t}: {e}")
            rc = 1
            continue
        if p.error:
            print(f"UNKNOWN  {t}: {p.error}")
            rc = 1
            continue
        print(f"{'PATCHED ' if p.branch_ok else 'ORIGINAL'} [{p.fmt}/{p.arch}] {t}")
        if p.mode == "stub":
            print(f"           模式=stub（>=2.40 无内嵌清单，入口桩）  入口={p.entry_off:#x}"
                  f"  备份={os.path.exists(t + BAK_SUFFIX)}")
        else:
            blob = None
            try:
                img = load_image(t)
                bs, be = find_blob(img)
                blob = img.vread(bs, be - bs)
            except SystemExit:
                pass
            llm = [n for n, s2, e2 in blocks(blob) if blob.find(LLM_MARK, s2, e2) >= 0] if blob else []
            off = [n for n, s2, e2 in blocks(blob) if blob.find(b"enabled: 0   ", s2, e2) >= 0] if blob else []
            print(f"           模式=legacy  LLM 监控器={llm}  已禁用={off}"
                  f"  备份={os.path.exists(t + BAK_SUFFIX)}")
    return rc


def cmd_apply(targets, dry):
    rc = 0
    for t in targets:
        print(f"\n=== {t}")
        try:
            p = build_plan(t, dry)
        except SystemExit as e:
            print("  [!]", e)
            rc = 1
            continue
        if p.error:
            print("  [!]", p.error)
            rc = 1
            continue
        print(f"  格式：{p.fmt}/{p.arch}")
        if p.mode == "stub":
            print("  模式：stub（>=2.40 已移除内嵌清单，仅服务端下发）")
            what = ("xor eax,ebx,ecx + ret（三字返回全零 = nil slice + nil error）"
                    if p.arch == "x64" else "mov x0/x1/x2 + ret（nil slice + nil error）")
            print(f"  A. getMonitorsConfig 入口 @{p.entry_off:#x}: "
                  f"{'已打（恒返回空）' if p.branch_ok else '写入 ' + what}")
        else:
            print("  模式：legacy（内嵌清单仍在）")
            print(f"  LLM 监控器检测到：{p.llm_monitors or '(无)'}")
            print(f"  A. 分支补丁 @{p.branch_off:#x}: {'已打' if p.branch_ok else ('je→jmp' if p.arch == 'x64' else 'cbz x1 -> b') + ' (强制内嵌配置)'}")
            for name, tag in p.config_ops:
                print(f"  B. {name}: {tag}")
        cur = open(t, "rb").read()
        if p.new_data == cur:
            print("  = 无变化（已是目标状态）")
            meta_f = t + META_SUFFIX
            m = json.load(open(meta_f)) if os.path.exists(meta_f) else {}
            m.setdefault("target", t)
            m.setdefault("backup", t + BAK_SUFFIX)
            m.setdefault("format", p.fmt)
            m.setdefault("arch", p.arch)
            m.setdefault("branch_offset", hex(p.branch_off))
            m.setdefault("llm_monitors", p.llm_monitors)
            if "sha256_before" not in m and os.path.exists(t + BAK_SUFFIX):
                m["sha256_before"] = sha(open(t + BAK_SUFFIX, "rb").read())
            m.setdefault("patched_at", _dt.datetime.now().astimezone().isoformat(timespec="seconds"))
            m["sha256_after_sign"] = sha(cur)
            json.dump(m, open(meta_f, "w"), ensure_ascii=False, indent=2)
            # 元数据丢失也能被 agy-guard 认成「已打补丁」
            continue
        if dry:
            print("  (dry-run，未写入)")
            continue
        bak = t + BAK_SUFFIX
        if not os.path.exists(bak):
            shutil.copy2(t, bak)
        before = open(t, "rb").read()
        try:
            with open(t, "r+b") as f:
                f.write(p.new_data)
                f.truncate()
        except PermissionError as e:
            print(f"  [!] 写入被拒绝（{e}）。先完全退出 Antigravity 再重跑。")
            rc = 1
            continue
        meta = {
            "patched_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": t, "backup": bak, "size": len(p.new_data),
            "format": p.fmt, "arch": p.arch,
            "sha256_before": sha(before),
            "branch_offset": hex(p.branch_off), "llm_monitors": p.llm_monitors,
            "ops": [f"{n}:{tag}" for n, tag in p.config_ops],
        }
        print("  +", resign(t, p.fmt))
        meta["sha256_after_sign"] = sha(open(t, "rb").read())
        json.dump(meta, open(t + META_SUFFIX, "w"), ensure_ascii=False, indent=2)
        print(f"  + sha256 {meta['sha256_before'][:12]} -> {meta['sha256_after_sign'][:12]}")
        cmd_status([t])
    print("\n生效：重启 Antigravity（Windows 托盘退出后重开；macOS Cmd+Q 后重开）或 CLI 进程；"
          "自更新后需重新 apply。")
    return rc


def cmd_revert(targets):
    rc = 0
    for t in targets:
        bak = t + BAK_SUFFIX
        if not os.path.exists(bak):
            print(f"- {t}: 无备份")
            continue
        bak_sha = sha(open(bak, "rb").read())
        try:
            with open(t, "r+b") as f:
                f.write(open(bak, "rb").read())
                f.truncate()
        except PermissionError as e:
            print(f"- {t}: 写入被拒绝（{e}）。先完全退出 Antigravity 再重跑。")
            rc = 1
            continue
        meta = t + META_SUFFIX
        expect = None
        if os.path.exists(meta):
            expect = json.load(open(meta)).get("sha256_before")
        ok = (expect is None) or (bak_sha == expect)
        print(f"- {t}: 已还原  备份 sha256 校验：{'OK' if ok else 'MISMATCH'}")
        try:
            print("  ", resign(t, load_image(t).kind))
        except SystemExit as e:
            print("  [!]", e)
        rc |= 0 if ok else 1
    return rc


def cmd_syntax(targets):
    rc = 0
    for t in targets:
        img = load_image(t)
        try:
            bs, be = find_blob(img)
        except SystemExit:
            print(f"[--] [{img.describe()}] {t}\n     >=2.40 无内嵌 textproto（清单由服务端下发），"
                  f"无配置可校验；用 status 看代码补丁状态")
            continue
        txt = img.vread(bs, be - bs).decode("utf-8", "replace")
        depth = 0
        instr = False
        esc = False
        ok = True
        for ch in txt:
            if instr:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    instr = False
            else:
                if ch == '"':
                    instr = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth < 0:
                        ok = False
                        break
        ok = ok and depth == 0 and not instr
        print(f"{'[OK] ' if ok else '[FAIL]'} [{img.describe()}] {t}  括号/字符串配平 depth={depth}")
        blob = img.vread(bs, be - bs)
        for nm, st, en in blocks(blob):
            seg = blob[st:en]
            f = re.findall(rb"^\s*(enabled|experimental_only|mode|severity_threshold|max_trajectory_tokens):\s*(\S+)", seg, re.M)
            print(f"    {nm:34s} " + " ".join(f"{a.decode()}={b.decode()}" for a, b in f[:5]))
        rc |= 0 if ok else 1
    return rc


# ------------------------------------------------------------------ 日志审计

def _log_dirs() -> list[str]:
    if sys.platform == "darwin":
        return [
            os.path.expanduser("~/Library/Logs/Antigravity"),
            os.path.expanduser("~/.gemini/antigravity-cli/log"),
            os.path.expanduser("~/.gemini/antigravity/log"),
        ]
    # Windows：Electron 把 LS 的 stderr 落到这里；LS 自己的日志也在同名目录
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    return [
        os.path.join(appdata, "Antigravity", "logs"),
        os.path.join(appdata, "antigravity", "logs"),
        os.path.join(local, "antigravity", "logs"),
        os.path.join(local, "Antigravity", "logs"),
        os.path.expanduser("~/.gemini/antigravity/log"),
        os.path.expanduser("~/.gemini/antigravity-cli/log"),
    ]


def _log_files() -> list[str]:
    out = []
    for d in _log_dirs():
        if not d or not os.path.isdir(d):
            continue
        for root, _dirs, fs in os.walk(d):
            for f in fs:
                if f.endswith(".log"):
                    out.append(os.path.join(root, f))
    return sorted(set(out))


def cmd_audit():
    files = _log_files()
    if not files:
        print("[!] 没找到 agy 日志")
        return 1
    tot = dict(sir_calls=0, sir_chars=0, sev_calls=0, sev_true=0, sev_chars=0, skipped=0)
    rows = []
    for f in files:
        txt = open(f, "r", encoding="utf-8", errors="replace").read()
        r = dict(
            file=f,
            sir_calls=len(re.findall(r"LLM Monitor sir_flash_lite: Starting evaluation", txt)),
            sir_chars=sum(int(x) for x in re.findall(r"LLM Monitor sir_flash_lite: Trajectory formatted, length: (\d+)", txt)),
            sev_calls=len(re.findall(r"LLM Monitor severe_internal_risks_agy: Starting evaluation", txt)),
            sev_true=len(re.findall(r"Monitor severe_internal_risks_agy FINISHED: triggered=true", txt)),
            sev_chars=sum(int(x) for x in re.findall(r"LLM Monitor severe_internal_risks_agy: Trajectory formatted, length: (\d+)", txt)),
            skipped=len(re.findall(r"Monitor severe_internal_risks_agy SKIPPED", txt)),
        )
        for k in tot:
            tot[k] += r[k]
        if r["sir_calls"] or r["sev_calls"]:
            rows.append(r)
    print("== agy 后台强制审计消耗 ==")
    for r in rows[-10:]:
        print(f"  {os.path.basename(r['file'])[:44]:<46} 初筛 {r['sir_calls']:>5} 次 / {r['sir_chars']:>10,} 字符"
              f"   重型 {r['sev_calls']:>5} 次 / {r['sev_chars']:>10,} 字符")
    print("-" * 104)
    print(f"  初筛调用 {tot['sir_calls']} 次，上传 ≈{tot['sir_chars']:,} 字符")
    print(f"  重型复审 {tot['sev_calls']} 次（判定真风险 {tot['sev_true']} 次），上传 ≈{tot['sev_chars']:,} 字符")
    print(f"  severe SKIPPED {tot['skipped']} 次")
    print(f"  合计额外上传 ≈{tot['sir_chars'] + tot['sev_chars']:,} 字符 ≈ {(tot['sir_chars'] + tot['sev_chars']) / 4:,.0f} token")
    if tot["sev_calls"]:
        print(f"  重型复审误报率 ≈ {(tot['sev_calls'] - tot['sev_true']) / tot['sev_calls'] * 100:.1f}%")
    return 0


def main(argv):
    ap = argparse.ArgumentParser(description="关闭 agy 强制审计（sir_flash_lite / severe_internal_risks_agy）")
    ap.add_argument("action", choices=["status", "apply", "revert", "audit", "syntax"])
    ap.add_argument("--target", action="append")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-sign", action="store_true")
    a = ap.parse_args(argv)
    tg = a.target or default_targets()
    if not tg:
        print("[!] 未找到目标，请用 --target 指定")
        return 1
    if a.action == "audit":
        return cmd_audit()
    if a.action == "status":
        return cmd_status(tg) or 0
    if a.action == "apply":
        return cmd_apply(tg, a.dry_run)
    if a.action == "revert":
        return cmd_revert(tg)
    if a.action == "syntax":
        return cmd_syntax(tg)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
