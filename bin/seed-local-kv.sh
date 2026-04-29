#!/usr/bin/env bash
# seed-local-kv 包装脚本：
#   1) 优先调用预编译二进制 ./bin/seed-local-kv，否则回退 go run
#   2) 口令优先级：--passphrase 参数 > 环境变量 GO_GM_PASSPHRASE > 交互式输入
#   3) 把口令通过环境变量传给子进程，避免出现在 ps 命令行
#
# 不依赖 go 的部署用法：
#   先在带 go 的机器构建：
#     go build -o ./bin/seed-local-kv ./cmd/seed-local-kv
#   再把 bin/seed-local-kv 与 bin/seed-local-kv.sh 一起拷到目标机器即可。
set -euo pipefail

usage() {
  cat <<'EOF'
用法:
  bin/seed-local-kv.sh --out <file> [选项]

选项:
  --out <file>          输出 KV 文件路径（必填，透传）
  --alias <name>        defaultAlias，默认 local-default（透传）
  --key-id <id>         defaultKeyCipher 的 keyId（透传）
  --data-key-id <id>    defaultDataKeyId（透传）
  --force               若文件已存在则覆盖（透传）
  --passphrase <pass>   口令（不传则用 GO_GM_PASSPHRASE 环境变量，再不传则交互式输入）
  -h, --help            显示帮助

执行优先级:
  ./bin/seed-local-kv 二进制（若存在）
  go run ./cmd/seed-local-kv（需要 go 工具链）
EOF
}

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
bin_path="$repo_root/bin/seed-local-kv"

forwarded=()
explicit_pass=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --passphrase) explicit_pass="${2:-}"; shift 2;;
    --passphrase=*) explicit_pass="${1#--passphrase=}"; shift;;
    *) forwarded+=("$1"); shift;;
  esac
done

if [[ -z "$explicit_pass" && -n "${GO_GM_PASSPHRASE:-}" ]]; then
  explicit_pass="$GO_GM_PASSPHRASE"
fi

if [[ -z "$explicit_pass" ]]; then
  if [[ ! -t 0 ]]; then
    echo "[seed-local-kv.sh] 当前不是交互终端且未提供口令" >&2
    exit 2
  fi
  printf "请输入 KV 口令 (无回显): " >&2
  read -rs explicit_pass
  echo >&2
fi

if [[ -z "$explicit_pass" ]]; then
  echo "[seed-local-kv.sh] 口令不能为空" >&2
  exit 2
fi

export GO_GM_PASSPHRASE="$explicit_pass"
unset explicit_pass

if [[ -x "$bin_path" ]]; then
  exec "$bin_path" "${forwarded[@]}"
fi

if ! command -v go >/dev/null 2>&1; then
  echo "[seed-local-kv.sh] 未找到二进制 $bin_path，且系统未安装 go；" >&2
  echo "  请在带 go 的机器先执行: go build -o ./bin/seed-local-kv ./cmd/seed-local-kv" >&2
  exit 3
fi

cd "$repo_root"
exec go run ./cmd/seed-local-kv "${forwarded[@]}"
