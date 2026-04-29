# LocalKV Container 阶段1 方案文档（简化版）

## 一、需求概述

- 在现有 `KeyContainer` 抽象下新增本地加密 KV 后端
- 存储模型：**内存 `map[string][]byte`**，整体序列化为 JSON 后用 SM4-GCM 加密落成单文件
- 仅支持：Read / Write / Delete / List

## 二、技术方案

### 2.1 架构

```
container/
  local_kv_container.go          LocalKVContainer 实现
  internal/secretkv/
    secretkv.go                  文件加密读写（SM4-GCM + Argon2id）
```

### 2.2 文件格式（自描述 JSON 头 + base64 密文，便于排查）

```json
{
  "magic": "GMKV",
  "version": 1,
  "kdf": {
    "algo": "argon2id",
    "time": 3,
    "memory": 65536,
    "threads": 4,
    "saltB64": "..."
  },
  "aead": "sm4-gcm",
  "nonceB64": "...",
  "ciphertextB64": "..."
}
```

明文 = `json.Marshal(map[string]string)` 或 `map[string][]byte`（推荐 base64 包装 value）。

### 2.3 加密流程

- KEK：`argon2id(passphrase, salt, time, memory, threads, keyLen=16)` → SM4 密钥
- AEAD：`cipher.NewGCM(sm4.NewCipher(key))`
- nonce：每次写入 12 字节随机
- AAD：固定 `"GMKV|v1"`，避免不同版本/不同文件密文互换

### 2.4 接口

复用 `KeyContainer`，并扩展 `KeyLister / KeyDeleter`：

```go
type KeyLister interface {
    List(ctx context.Context) ([]KeyMeta, error)
}

type KeyDeleter interface {
    Delete(ctx context.Context, alias string) error
}
```

### 2.5 配置

```go
type LocalKVConfig struct {
    Path       string         // 文件路径
    Passphrase string         // 派生 KEK
    KDF        KDFParams      // 可选，零值取默认
}
```

### 2.6 行为约定

- 启动时：若文件不存在 → 视为空 store；存在 → 解密载入内存
- 写：内存 map 修改 → 整体加密 → 临时文件 → fsync → rename 原子替换
- 读：直接命中内存 map
- 删：内存 map 删除后整体落盘
- 并发：`sync.RWMutex`，读并发 / 写串行

### 2.7 错误模型

- `ErrAliasNotFound`
- `ErrIncorrectPassword`
- `ErrCorrupted`

## 三、开发计划

- [x] 方案文档
- [ ] `internal/secretkv/secretkv.go`：Argon2id KDF + SM4-GCM 文件读写
- [ ] `LocalKVContainer`：Read/Write/Delete/List + 缓存
- [ ] container 包扩展：`KeyLister/KeyDeleter`、`ContainerConfig.LocalKV`、Validate
- [ ] 测试：写→读→列→删→重复读、错误口令、空文件初始化、原子写崩溃恢复

## 四、风险

- 单文件全量重写，大量 entry 时 IO 放大（阶段1可接受，阶段2再上 bbolt）
- 进程内 KEK 仍是普通 `[]byte`（阶段2引入 zeroize/mlock）
- Passphrase 注入方式：默认从配置读取，生产建议外部 secret 管理

## 五、种子工具 cmd/seed-local-kv

替代历史脚本 `bin/generate-kms-local-config.sh`，一次性生成本地国密密钥并写入容器：

```
GO_GM_PASSPHRASE='...' go run ./cmd/seed-local-kv \
  --out ./local.gmkv \
  [--alias local-default] \
  [--key-id local-key-xxxx] \
  [--data-key-id local-datakey-xxxx] \
  [--force]
```

实现拆为两层：

- `crypto.GenerateLocalSeed`：纯函数，生成 `LocalSeed{SM2 PKCS#8 私钥 / X.509 公钥 / 16B SM4 主密钥 / 32B HMAC 密钥 / keyId / alias / dataKeyId}`，无 IO。
- `cmd/seed-local-kv`：把 `LocalSeed.AsKVMap()` 的每个条目通过 `LocalKVContainer.Write` 写入加密文件（即沿用 SM4-GCM + Argon2id 落盘）。

写入的 alias 常量集中在 `crypto/seed.go`（`crypto.AliasDefault*`），与历史 properties 字段名对齐，便于业务侧读取。
