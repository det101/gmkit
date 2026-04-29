// Package main demonstrates the end-to-end flow:
//
//   1) Load the local_kv container (decrypt with passphrase).
//   2) Build a GMProvider; default SM2/SM4/HMAC keys are read once and cached.
//   3) Run SM3 hash, SM2 sign/verify, SM4-GCM encrypt/decrypt against the
//      cached default keys.
//
// Run:
//
//	GO_GM_PASSPHRASE='your-passphrase' go run ./example/local-kv-gm
//	GO_GM_PASSPHRASE='your-passphrase' go run ./example/local-kv-gm --in ./local.gmkv
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/det101/gmkit/container"
	"github.com/det101/gmkit/crypto"
)

const passphraseEnv = "GO_GM_PASSPHRASE"

func main() {
	in := flag.String("in", "./local.gmkv", "本地 KV 文件路径")
	flag.Parse()

	pass := os.Getenv(passphraseEnv)
	if strings.TrimSpace(pass) == "" {
		log.Fatalf("缺少 passphrase：请设置环境变量 %s", passphraseEnv)
	}

	ctx := context.Background()

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       *in,
		Passphrase: pass,
	})
	if err != nil {
		log.Fatalf("打开容器失败: %v", err)
	}
	fmt.Printf("[1/5] 加载容器   : %s\n", *in)

	p, err := crypto.NewGMProvider(ctx, c)
	if err != nil {
		log.Fatalf("初始化 GMProvider 失败: %v", err)
	}
	info := p.Info()
	fmt.Printf("[2/5] 初始化 GM  : mode=%s keyId=%s alias=%s dataKeyId=%s\n",
		p.Mode(), info.KeyID, info.Alias, info.DataKeyID)

	hashInput := []byte("hello sm3")
	digest, err := p.Hash(hashInput)
	if err != nil {
		log.Fatalf("hash: %v", err)
	}
	fmt.Printf("[3/5] SM3 摘要   : input=%q\n", hashInput)
	fmt.Printf("                   bytes=%d\n", len(digest))
	fmt.Printf("                   hex  =%s\n", hex.EncodeToString(digest))

	msg := []byte("payload-" + time.Now().Format("150405"))
	sig, err := p.Sign(msg, nil)
	if err != nil {
		log.Fatalf("sign: %v", err)
	}
	ok, err := p.Verify(msg, sig, nil)
	if err != nil {
		log.Fatalf("verify: %v", err)
	}
	fmt.Printf("[4/5] SM2 签验   : msg=%q\n", msg)
	fmt.Printf("                   verify=%v\n", ok)
	fmt.Printf("                   sig (%d bytes, base64)=%s\n", len(sig), base64.StdEncoding.EncodeToString(sig))

	plain := []byte("hello sm4-gcm")
	ct, err := p.Encrypt(plain, nil, nil)
	if err != nil {
		log.Fatalf("encrypt: %v", err)
	}
	pt, err := p.Decrypt(ct, nil, nil)
	if err != nil {
		log.Fatalf("decrypt: %v", err)
	}
	if string(pt) != string(plain) {
		log.Fatalf("SM4-GCM 往返失败: got %q want %q", pt, plain)
	}
	fmt.Printf("[5/5] SM4-GCM    : plain=%q\n", plain)
	fmt.Printf("                   ct (%d bytes, base64)=%s\n", len(ct), base64.StdEncoding.EncodeToString(ct))
	fmt.Printf("                   ct (hex)=%s\n", hex.EncodeToString(ct))
	fmt.Printf("                   decrypted=%q\n", pt)
}
