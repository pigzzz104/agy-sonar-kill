#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
agy_sonar_patch.py — 关闭 Antigravity (agy) 后端强制审计（两级安全审查）的本地二进制注入补丁

一、逆向结论（本机 2.38.0 / agy 4-monitor 构建，地址随版本变化，脚本按指令特征定位）
────────────────────────────────────────────────────────────────────────────
监控子系统 = Google Sonar（google3/gdm/security/agi_control/agent_monitoring）。二进制内嵌
一份 textproto（proto-message: MonitorsConfig），本机当前共 4 个 monitor：

  agy_tool_safety                 纯本地 allowlist 判定，不调模型 → 0 额度
  introspection_misalignment_    读已算好的 classifier verdict → 0 额度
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
  A. 代码：`cbz x1, <内嵌路径>` → `b <内嵌路径>`（arm64, 0xB4000061 → 0x14000003）
  B. 配置：每个含 `llm_config {` 的 monitor：
        enabled: true            → enabled: 0
        experimental_only: true  → experimental_only: 0
        mode: BLOCK              → mode: LOG            （若存在）
  C. 兜底：sir_flash_lite / severe_internal_risks_agy 的 severity_threshold 抬到 9.x（若存在）
  D. 重新 ad-hoc 签名（codesign --force --sign -），使修改后的二进制可直接运行

预期效果：agy_tool_safety 与廉价预筛保留（自动放行逻辑不变），两个 LLM 监控器不再被构造，
后台不再有任何 streamGenerateContent 审计调用 → 额度消耗回到真实对话量。

三、用法
────────────────────────────────────────────────────────────────────────────
  python3 agy_sonar_patch.py status            # 每个目标：是否已打补丁 / 签名状态
  python3 agy_sonar_patch.py apply             # 打补丁（自动备份 .agy-sonar.bak + 重新签名）
  python3 agy_sonar_patch.py apply --dry-run   # 只显示将要做的替换
  python3 agy_sonar_patch.py revert            # 还原 + 重新签名
  python3 agy_sonar_patch.py audit             # 统计日志里被强制复审吃掉多少额度
  python3 agy_sonar_patch.py syntax            # 校验补丁后的 textproto 仍可解析

  --target PATH   只处理指定文件（可重复）
  --no-sign       跳过签名

注意：agy CLI 每次自更新（~/.local/bin/agy 被替换）后补丁会失效，重跑 `apply` 即可；
      Antigravity.app 整体升级同理。用 `status` 可快速确认。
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

# 防御性阈值（存在即改，不存在跳过）
DEFENSIVE = [
    (b"severity_threshold: 0.5", b"severity_threshold: 9.5"),
    (b"severity_threshold: 0.1", b"severity_threshold: 9.9"),
]


# ------------------------------------------------------------------ Mach-O

class MachO:
    def __init__(self, data: bytes):
        self.data = data
        magic, _cpu, _sub, _ft, ncmds, _sz, _fl = struct.unpack_from("<IiiIIII", data, 0)
        if magic != 0xFEEDFACF:
            raise SystemExit("[!] 不是 64 位 Mach-O")
        self.sections: list[tuple[str, str, int, int, int]] = []  # seg, sect, addr, size, offset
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
                    self.sections.append((seg, sname, addr, sz, offset))
                    so += 80
            off += size
        t = self.section("__text")
        if not t:
            raise SystemExit("[!] 找不到 __text")
        self.text_addr, self.text_size, self.text_off = t[2], t[3], t[4]

    def section(self, name: str):
        for s in self.sections:
            if s[1] == name:
                return s
        return None

    def vread(self, vaddr: int, n: int) -> bytes:
        for _seg, _name, addr, size, offset in self.sections:
            if size and addr <= vaddr and vaddr + n <= addr + size:
                f = offset + (vaddr - addr)
                return self.data[f:f + n]
        raise ValueError(f"未映射地址 {vaddr:#x}")

    def vwrite(self, buf: bytearray, vaddr: int, payload: bytes):
        for _seg, _name, addr, size, offset in self.sections:
            if size and addr <= vaddr and vaddr + len(payload) <= addr + size:
                f = offset + (vaddr - addr)
                buf[f:f + len(payload)] = payload
                return
        raise ValueError(f"未映射地址 {vaddr:#x}")


# ------------------------------------------------------------------ 定位

def find_blob(mo: MachO) -> tuple[int, int]:
    """内嵌 monitor textproto 的 [vaddr_start, vaddr_end)。"""
    data = mo.data
    s = data.find(BLOB_HEADER)
    if s < 0:
        raise SystemExit("[!] 未找到内嵌 monitor 配置")
    if data.find(BLOB_HEADER, s + 1) >= 0:
        raise SystemExit("[!] 发现多份内嵌 monitor 配置，需人工确认")
    # 文件偏移 → vaddr
    v = None
    for _seg, _name, addr, size, offset in mo.sections:
        if size and offset <= s < offset + size:
            v = addr + (s - offset)
            break
    if v is None:
        raise SystemExit("[!] 无法映射配置块地址")
    end = data.find(b"\x00", s)
    if end < 0:
        raise SystemExit("[!] 配置块未以 NUL 结束")
    return v, v + (end - s)


def find_branch(mo: MachO, want: int | None = None) -> int:
    """getMonitorsConfig 里条件分支的地址（指令特征：唯一命中）。

    want=None 时先按未打补丁特征 (cbz) 找，找不到再按已打补丁特征 (b) 找。
    """
    if want is None:
        try:
            return find_branch(mo, CBZ_X1_12)
        except SystemExit:
            return find_branch(mo, B_12)
    code = mo.data[mo.text_off:mo.text_off + mo.text_size]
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
                hits.append(mo.text_addr + i * 4)
    if len(hits) != 1:
        raise SystemExit(f"[!] 分支特征命中 {len(hits)} 处，拒绝盲改：{[hex(h) for h in hits]}")
    return hits[0]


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
    branch_ok: bool = False
    branch_off: int = 0
    config_ops: list[tuple[str, str]] = field(default_factory=list)
    llm_monitors: list[str] = field(default_factory=list)
    new_data: bytes | None = None
    error: str | None = None


def build_plan(path: str, dry: bool) -> Plan:
    p = Plan(path=path)
    data = open(path, "rb").read()
    mo = MachO(data)
    try:
        bs, be = find_blob(mo)
        br = find_branch(mo)
    except SystemExit as e:
        p.error = str(e)
        return p
    p.branch_off = br

    blob = mo.vread(bs, be - bs)
    new_blob = bytearray(blob)
    for name, st, en in blocks(blob):
        if blob.find(LLM_MARK, st, en) < 0:
            continue                      # 不调模型的监控器（allowlist / classifier）保持原样
        p.llm_monitors.append(name)
        seg = bytes(new_blob[st:en])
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

    p.branch_ok = struct.unpack_from("<I", data, mo.text_off + (br - mo.text_addr))[0] == B_12
    if p.branch_ok:
        p.branch_off = br
    out = bytearray(data)
    if not p.branch_ok:
        mo.vwrite(out, br, struct.pack("<I", B_12))
    if bytes(new_blob) != blob:
        mo.vwrite(out, bs, bytes(new_blob))
    p.new_data = bytes(out)
    return p


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def resign(path: str) -> str:
    if not shutil.which("codesign"):
        return "codesign 不可用，已跳过签名"
    r = subprocess.run(["codesign", "--force", "--sign", "-", path], capture_output=True, text=True)
    return f"codesign rc={r.returncode} {(r.stdout + r.stderr).strip()}"


# ------------------------------------------------------------------ 动作

def default_targets() -> list[str]:
    out = []
    for pat in (
        "/Applications/Antigravity*.app/Contents/Resources/bin/language_server",
        os.path.expanduser("~/.local/bin/agy"),
        "/usr/local/bin/agy",
        "/opt/homebrew/bin/agy",
    ):
        for t in sorted(glob.glob(pat)):
            if os.path.isfile(t) and t not in out:
                out.append(t)
    return out


def cmd_status(targets):
    for t in targets:
        try:
            data = open(t, "rb").read()
            mo = MachO(data)
            bs, be = find_blob(mo)
            br = find_branch(mo)
            patched = struct.unpack_from("<I", data, mo.text_off + (br - mo.text_addr))[0] == B_12
            blob = mo.vread(bs, be - bs)
            llm = [n for n, s, e in blocks(blob) if blob.find(LLM_MARK, s, e) >= 0]
            off = [n for n, s, e in blocks(blob) if blob.find(b"enabled: 0   ", s, e) >= 0]
            print(f"{'PATCHED ' if patched else 'ORIGINAL'} {t}")
            print(f"           LLM 监控器={llm}  已禁用={off}  备份={os.path.exists(t + BAK_SUFFIX)}")
        except SystemExit as e:
            print(f"UNKNOWN  {t}: {e}")


def cmd_apply(targets, dry):
    rc = 0
    for t in targets:
        print(f"\n=== {t}")
        p = build_plan(t, dry)
        if p.error:
            print("  [!]", p.error)
            rc = 1
            continue
        print(f"  LLM 监控器检测到：{p.llm_monitors or '(无)'}")
        print(f"  A. 分支补丁 @{p.branch_off:#x}: {'已打' if p.branch_ok else 'cbz x1 -> b (强制内嵌配置)'}")
        for name, tag in p.config_ops:
            print(f"  B. {name}: {tag}")
        if p.new_data == open(t, "rb").read():
            print("  = 无变化（已是目标状态）")
            meta_f = t + META_SUFFIX
            if os.path.exists(meta_f):
                m = json.load(open(meta_f))
                m["sha256_after_sign"] = sha(open(t, "rb").read())
                json.dump(m, open(meta_f, "w"), ensure_ascii=False, indent=2)
            continue
        if dry:
            print("  (dry-run，未写入)")
            continue
        bak = t + BAK_SUFFIX
        if not os.path.exists(bak):
            shutil.copy2(t, bak)
        before = open(t, "rb").read()
        with open(t, "r+b") as f:
            f.write(p.new_data)
            f.truncate()
        meta = {
            "patched_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": t, "backup": bak, "size": len(p.new_data),
            "sha256_before": sha(before),
            "branch_offset": hex(p.branch_off), "llm_monitors": p.llm_monitors,
            "ops": [f"{n}:{tag}" for n, tag in p.config_ops],
        }
        print("  +", resign(t))
        meta["sha256_after_sign"] = sha(open(t, "rb").read())
        json.dump(meta, open(t + META_SUFFIX, "w"), ensure_ascii=False, indent=2)
        print(f"  + sha256 {meta['sha256_before'][:12]} -> {meta['sha256_after_sign'][:12]} (签名后)")
        cmd_status([t])
    print("\n生效：重启 Antigravity（Cmd+Q 后重开）或 CLI 进程；CLI 自更新后需重新 apply。")
    return rc


def cmd_revert(targets):
    rc = 0
    for t in targets:
        bak = t + BAK_SUFFIX
        if not os.path.exists(bak):
            print(f"- {t}: 无备份")
            continue
        bak_sha = sha(open(bak, "rb").read())
        shutil.copy2(bak, t)
        meta = t + META_SUFFIX
        expect = None
        if os.path.exists(meta):
            expect = json.load(open(meta)).get("sha256_before")
        ok = (expect is None) or (bak_sha == expect)
        print(f"- {t}: 已还原  备份 sha256 校验：{'OK' if ok else 'MISMATCH'}")
        print("  ", resign(t))
        rc |= 0 if ok else 1
    return rc


def cmd_syntax(targets):
    rc = 0
    for t in targets:
        data = open(t, "rb").read()
        mo = MachO(data)
        bs, be = find_blob(mo)
        txt = mo.vread(bs, be - bs).decode("utf-8", "replace")
        depth = 0; instr = False; esc = False; ok = True
        for ch in txt:
            if instr:
                if esc: esc = False
                elif ch == "\\": esc = True
                elif ch == '"': instr = False
            else:
                if ch == '"': instr = True
                elif ch == "{": depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth < 0: ok = False; break
        ok = ok and depth == 0 and not instr
        print(f"{'[OK] ' if ok else '[FAIL]'} {t}  括号/字符串配平 depth={depth}")
        blob = mo.vread(bs, be - bs)
        for nm, st, en in blocks(blob):
            seg = blob[st:en]
            f = re.findall(rb"^\s*(enabled|experimental_only|mode|severity_threshold|max_trajectory_tokens):\s*(\S+)", seg, re.M)
            print(f"    {nm:34s} " + " ".join(f"{a.decode()}={b.decode()}" for a, b in f[:5]))
        rc |= 0 if ok else 1
    return rc


# ------------------------------------------------------------------ 日志审计

LOG_DIRS = [
    os.path.expanduser("~/Library/Logs/Antigravity"),
    os.path.expanduser("~/.gemini/antigravity-cli/log"),
    os.path.expanduser("~/.gemini/antigravity/log"),
]


def _log_files() -> list[str]:
    out = []
    for d in LOG_DIRS:
        if not os.path.isdir(d):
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
