#!/bin/sh
# ===== 测试数对账门（test-count-check）：README 声明 = moon test 实际总数 =====
# README 测试节固定写 `# N 项测试`；新增/删除测试时若忘记同步 README，
# 此门在 CI 静态作业不绿。
set -u
cd "$(git rev-parse --show-toplevel)"

if ! out=$(moon test --target wasm 2>&1); then
  printf '%s\n' "$out" | tail -n 40
  echo "  ✗ moon test --target wasm 失败"
  exit 1
fi

actual=$(printf '%s\n' "$out" | sed -n 's/^Total tests: \([0-9][0-9]*\),.*/\1/p' | tail -n 1)
declared=$(sed -n 's/^moon test --target native *# \([0-9][0-9]*\) .*/\1/p' README.md | head -n 1)

if [ -z "$actual" ]; then
  echo "  ✗ 未从 moon test 输出解析到 Total tests"
  exit 1
fi
if [ -z "$declared" ]; then
  echo "  ✗ 未从 README.md 解析到测试数声明"
  exit 1
fi
if [ "$actual" != "$declared" ]; then
  echo "  ✗ README 测试数漂移：README=$declared 实际=$actual"
  exit 1
fi
echo "  ✓ 测试数对账通过：$actual 项"
