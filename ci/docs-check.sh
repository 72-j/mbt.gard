#!/bin/sh
# ===== 文档门（docs-check）：guides/** 的结构、可发现性与测试数对账 =====
# 五底线，全部可机检（任一不满足即红）：
#   ① 每页恰一个 H1（排除代码块内的 `#` 注释）；
#   ② 相对链接零死链（guides/** 与 README.md、spec.md、SECURITY.md、CHANGELOG.md 同扫——引用必须可达）；
#   ③ guides 页命名 kebab-case（[a-z0-9][a-z0-9-]*.md）；
#   ④ 每个非索引页被 guides/README.md 索引（防孤岛页）；
#   ⑤ README 测试数声明 = moon test 实际总数（委托 ci/test-count-check.sh）。
set -u
cd "$(git rev-parse --show-toplevel)"
fail=0
bad() { echo "  ✗ $1"; fail=1; }
ok()   { echo "  ✓ $1"; }

# ① 恰一 H1 + ③ kebab-case（索引页 README.md 豁免 ③——约定名）
n=0
for p in $(find guides -name '*.md' | sort); do
  n=$((n+1))
  h1=$(awk '/^```/{f=!f; next} !f && /^# /{c++} END{print c+0}' "$p")
  [ "$h1" = "1" ] || bad "① $p H1 数 = $h1（须恰一）"
  base=$(basename "$p")
  [ "$base" = "README.md" ] && continue
  printf '%s' "$base" | grep -qE '^[0-9a-z][0-9a-z-]*\.md$' || bad "③ $base 非 kebab-case"
done
[ "$n" -gt 0 ] && ok "① guides $n 页 H1 各恰一" || bad "guides 无页面"

# ② 相对链接零死链（目标相对链接文件所在目录解析；跳过 http/mailto/纯锚点）
dead=0
for p in $(find guides -name '*.md' | sort) README.md spec.md SECURITY.md CHANGELOG.md; do
  d=$(dirname "$p")
  for l in $(grep -oE '\]\([^)]+\)' "$p" | sed -E 's/^\]\(//; s/\)$//' | grep -vE '^(https?:|mailto:|#)' | sed -E 's/#.*$//' | sort -u); do
    [ -n "$l" ] || continue
    if [ ! -f "$d/$l" ] && [ ! -f "$l" ]; then
      bad "② $p -> $l 不可达"
      dead=$((dead+1))
    fi
  done
done
[ "$dead" = "0" ] && ok "② 相对链接零死链"

# ④ 索引覆盖（每个非索引页被 guides/README.md 引用）
island=0
for p in guides/*.md; do
  [ "$(basename "$p")" = "README.md" ] && continue
  grep -q "$(basename "$p")" guides/README.md || { bad "④ $p 未被 guides/README.md 索引"; island=$((island+1)); }
done
[ "$island" = "0" ] && ok "④ 索引覆盖全（无孤岛页）"

# ⑤ 测试数对账（README 声明 = moon test 实际总数）
if ! sh ci/test-count-check.sh; then
  fail=1
fi

if [ "$fail" = "0" ]; then
  echo "== 文档门全绿 ✓ =="
else
  echo "== 文档门有 FAIL（见上 ✗ 行）=="; exit 1
fi
