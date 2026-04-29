// Command seed-local-kv generates a fresh GM key set (SM2 keypair, SM4
// default cipher, HMAC key, identifiers) and persists it into a local_kv
// container file (SM4-GCM + Argon2id).
//
// It replaces the legacy bin/generate-kms-local-config.sh script: the same
// material is produced, but instead of plaintext properties, the output is an
// encrypted single-file KV store consumable by container.LocalKVContainer.
//
// Usage:
//
//	GO_GM_PASSPHRASE=... seed-local-kv --out ./local.gmkv [--alias ...]
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/det101/gmkit/container"
	"github.com/det101/gmkit/crypto"
)

const passphraseEnv = "GO_GM_PASSPHRASE"

type cliOptions struct {
	out        string
	passphrase string
	keyID      string
	alias      string
	dataKeyID  string
	force      bool
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "seed-local-kv:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if err := opts.validate(); err != nil {
		return err
	}

	if opts.force {
		if err := os.Remove(opts.out); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("force-remove %s: %w", opts.out, err)
		}
	}

	seed, err := crypto.GenerateLocalSeed(crypto.SeedOptions{
		KeyID:        opts.keyID,
		DefaultAlias: opts.alias,
		DataKeyID:    opts.dataKeyID,
	})
	if err != nil {
		return fmt.Errorf("generate seed: %w", err)
	}

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       opts.out,
		Passphrase: opts.passphrase,
	})
	if err != nil {
		return fmt.Errorf("open local_kv: %w", err)
	}

	ctx := context.Background()
	entries := seed.AsKVMap()
	aliases := make([]string, 0, len(entries))
	for alias := range entries {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)

	for _, alias := range aliases {
		req := container.KeyWriteRequest{
			Alias:     alias,
			KeyBase64: base64.StdEncoding.EncodeToString(entries[alias]),
		}
		if err := c.Write(ctx, req); err != nil {
			return fmt.Errorf("write alias %s: %w", alias, err)
		}
	}

	printSummary(stdout, opts.out, seed, aliases)
	return nil
}

func parseFlags(args []string, stderr io.Writer) (*cliOptions, error) {
	fs := flag.NewFlagSet("seed-local-kv", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `用法: seed-local-kv --out <file> [选项]

生成一份本地国密密钥（SM2 对 / SM4 默认密钥 / HMAC 密钥 / 关联标识），
写入 local_kv 容器加密文件（SM4-GCM + Argon2id）。

参数:
  --out          输出 KV 文件路径（必填）
  --passphrase   加密 KV 文件的口令；为空时回退到 %s 环境变量
  --key-id       defaultKeyCipher 的 keyId，默认 "local-key-<8 hex>"
  --alias        defaultAlias，默认 "local-default"
  --data-key-id  defaultDataKeyId，默认 "local-datakey-<8 hex>"
  --force        如果目标文件已存在则先删除再写
  -h, --help     显示帮助

写入条目（alias -> 类型）:
  %s          -> string (keyId)
  %s             -> 16 bytes (SM4 raw)
  %s                -> string
  %s     -> bytes (PKCS#8 DER)
  %s      -> bytes (X.509 DER)
  %s        -> string
  %s                  -> 32 bytes (HMAC raw)
`,
			passphraseEnv,
			crypto.AliasDefaultKeyCipherID,
			crypto.AliasDefaultKeyCipher,
			crypto.AliasDefaultAlias,
			crypto.AliasDefaultSm2PrivateKey,
			crypto.AliasDefaultSm2PublicKey,
			crypto.AliasDefaultDataKeyID,
			crypto.AliasHMACKey,
		)
	}

	opts := &cliOptions{}
	fs.StringVar(&opts.out, "out", "", "输出 KV 文件路径")
	fs.StringVar(&opts.passphrase, "passphrase", "", "加密 KV 文件的口令；为空时回退到环境变量")
	fs.StringVar(&opts.keyID, "key-id", "", "defaultKeyCipher 的 keyId")
	fs.StringVar(&opts.alias, "alias", "", "defaultAlias")
	fs.StringVar(&opts.dataKeyID, "data-key-id", "", "defaultDataKeyId")
	fs.BoolVar(&opts.force, "force", false, "若目标文件已存在则先删除")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if opts.passphrase == "" {
		opts.passphrase = os.Getenv(passphraseEnv)
	}
	return opts, nil
}

func (o *cliOptions) validate() error {
	if strings.TrimSpace(o.out) == "" {
		return errors.New("--out 是必填项")
	}
	if strings.TrimSpace(o.passphrase) == "" {
		return fmt.Errorf("缺少 passphrase：请通过 --passphrase 或环境变量 %s 提供", passphraseEnv)
	}
	return nil
}

func printSummary(w io.Writer, path string, seed *crypto.LocalSeed, aliases []string) {
	fmt.Fprintln(w, "已写入 local_kv 容器")
	fmt.Fprintln(w, "  文件路径   :", path)
	fmt.Fprintln(w, "  keyId      :", seed.KeyID)
	fmt.Fprintln(w, "  alias      :", seed.DefaultAlias)
	fmt.Fprintln(w, "  dataKeyId  :", seed.DataKeyID)
	fmt.Fprintln(w, "  条目数     :", len(aliases))
	for _, alias := range aliases {
		fmt.Fprintln(w, "    -", alias)
	}
}
