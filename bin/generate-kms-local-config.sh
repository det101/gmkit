#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
生成 kms-local.properties 的随机国密配置项（含 SM2 密钥对）。

用法:
  ./file/generate-kms-local-config.sh
  ./file/generate-kms-local-config.sh --output ./file/kms-local.generated.properties
  ./file/generate-kms-local-config.sh --key-id local-key-1 --alias local-default

参数:
  --output <file>     输出文件路径（不传则打印到 stdout）
  --key-id <id>       defaultKeyCipher 的 keyId（默认随机）
  --alias <alias>     kms.local.defaultAlias（默认 local-default）
  -h, --help          显示帮助

说明:
  - defaultSm2PrivateKey: SM2 私钥（PKCS#8 DER 的 Base64）
  - defaultSm2PublicKey : SM2 公钥（X.509 DER 的 Base64）
EOF
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "缺少命令: $1" >&2
    exit 1
  fi
}

OUTPUT_FILE=""
KEY_ID=""
DEFAULT_ALIAS="local-default"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      OUTPUT_FILE="${2:-}"
      shift 2
      ;;
    --key-id)
      KEY_ID="${2:-}"
      shift 2
      ;;
    --alias)
      DEFAULT_ALIAS="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      usage
      exit 1
      ;;
  esac
done

require_cmd openssl
require_cmd base64
require_cmd tr

if ! openssl ecparam -list_curves 2>/dev/null | awk '{print $1}' | grep -qi '^SM2$'; then
  echo "当前 openssl 未检测到 SM2 曲线支持（ecparam -list_curves 中无 SM2）。" >&2
  exit 1
fi

if [[ -z "$KEY_ID" ]]; then
  KEY_ID="local-key-$(openssl rand -hex 4)"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

SEC1_KEY="$TMP_DIR/sm2-sec1.pem"
PKCS8_KEY="$TMP_DIR/sm2-private-pkcs8.pem"
PUBLIC_KEY="$TMP_DIR/sm2-public.pem"

openssl ecparam -genkey -name SM2 -out "$SEC1_KEY" >/dev/null 2>&1
openssl pkcs8 -topk8 -nocrypt -in "$SEC1_KEY" -out "$PKCS8_KEY" >/dev/null 2>&1
openssl pkey -in "$PKCS8_KEY" -pubout -out "$PUBLIC_KEY" >/dev/null 2>&1

SM2_PRIVATE_B64="$(sed '/-----/d' "$PKCS8_KEY" | tr -d '\n')"
SM2_PUBLIC_B64="$(sed '/-----/d' "$PUBLIC_KEY" | tr -d '\n')"

DEFAULT_KEY_RAW_B64="$(openssl rand -base64 16 | tr -d '\n')"
HMAC_KEY_B64="$(openssl rand -base64 32 | tr -d '\n')"
DEFAULT_DATA_KEY_ID="local-datakey-$(openssl rand -hex 4)"

CONTENT="$(cat <<EOF
# 本地国密示例配置（自动生成）
kms.provider=LOCAL_GM

# keyCipher 格式：keyId:base64Key
kms.local.defaultKeyCipher=${KEY_ID}:${DEFAULT_KEY_RAW_B64}
kms.local.defaultAlias=${DEFAULT_ALIAS}

# 可选
kms.local.defaultSm2PrivateKey=${SM2_PRIVATE_B64}
kms.local.defaultSm2PublicKey=${SM2_PUBLIC_B64}
kms.local.defaultDataKeyId=${DEFAULT_DATA_KEY_ID}
kms.local.hmacKey=${HMAC_KEY_B64}
EOF
)"

if [[ -n "$OUTPUT_FILE" ]]; then
  printf '%s\n' "$CONTENT" > "$OUTPUT_FILE"
  chmod 600 "$OUTPUT_FILE" || true
  echo "已生成配置文件: $OUTPUT_FILE"
else
  printf '%s\n' "$CONTENT"
fi
