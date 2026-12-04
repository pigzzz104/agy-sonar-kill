#!/bin/bash
# agy-guard.sh — agy CLI 包装器：自更新后自动重打 sonar-kill 补丁，再执行真正的 agy。
#
# 安装（二选一）：
#   alias agy="/绝对路径/agy-sonar-kill/agy-guard.sh"   # 换成你 clone 下来的实际路径
#   或把本脚本软链到 PATH 里更靠前的目录并改名（例如 ~/.local/bin/agy-guard）
#
# 逻辑：比对当前二进制 sha256 与补丁后记录的 sha256_after；不一致（= 被更新覆盖）就重新 apply。

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATCHER="$HERE/agy_sonar_patch.py"
TARGET="${AGY_BIN:-$HOME/.local/bin/agy}"

if [ ! -x "$TARGET" ]; then
  echo "agy-guard: 找不到 $TARGET" >&2
  exit 127
fi

meta="${TARGET}.agy-sonar.json"
need=1
if [ -f "$meta" ]; then
  want="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("sha256_after_sign") or d.get("sha256_after") or "")' "$meta" 2>/dev/null)"
  have="$(shasum -a 256 "$TARGET" | awk '{print $1}')"
  [ -n "$want" ] && [ "$want" = "$have" ] && need=0
fi

if [ "$need" = "1" ]; then
  echo "agy-guard: 检测到 agy 被更新/未打补丁，重打..." >&2
  python3 "$PATCHER" apply --target "$TARGET" >&2 || echo "agy-guard: 补丁失败，继续原样启动" >&2
fi

exec "$TARGET" "$@"
