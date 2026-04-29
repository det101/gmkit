package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/det101/gmkit/container"
	"github.com/det101/gmkit/crypto"

	gmx509 "github.com/tjfoc/gmsm/x509"
)

func TestRun_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "seed.gmkv")
	const passphrase = "seed-test-passphrase"

	args := []string{
		"--out", out,
		"--passphrase", passphrase,
		"--alias", "tenant-a-default",
		"--key-id", "tenant-a-key-1",
		"--data-key-id", "tenant-a-datakey-1",
	}

	var stdout, stderr bytes.Buffer
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\nstderr=%s", err, stderr.String())
	}

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       out,
		Passphrase: passphrase,
	})
	if err != nil {
		t.Fatalf("reopen kv: %v", err)
	}

	ctx := context.Background()
	metas, err := c.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(metas) != 7 {
		t.Fatalf("entry count: got %d want 7", len(metas))
	}

	mustReadStr := func(alias string) string {
		t.Helper()
		entry, err := c.Read(ctx, container.KeyQuery{Alias: alias})
		if err != nil {
			t.Fatalf("read %s: %v", alias, err)
		}
		raw, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
		if err != nil {
			t.Fatalf("decode %s: %v", alias, err)
		}
		return string(raw)
	}
	mustReadBytes := func(alias string) []byte {
		t.Helper()
		entry, err := c.Read(ctx, container.KeyQuery{Alias: alias})
		if err != nil {
			t.Fatalf("read %s: %v", alias, err)
		}
		raw, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
		if err != nil {
			t.Fatalf("decode %s: %v", alias, err)
		}
		return raw
	}

	if got, want := mustReadStr(crypto.AliasDefaultKeyCipherID), "tenant-a-key-1"; got != want {
		t.Fatalf("keyID: got %q want %q", got, want)
	}
	if got, want := mustReadStr(crypto.AliasDefaultAlias), "tenant-a-default"; got != want {
		t.Fatalf("alias: got %q want %q", got, want)
	}
	if got, want := mustReadStr(crypto.AliasDefaultDataKeyID), "tenant-a-datakey-1"; got != want {
		t.Fatalf("dataKeyID: got %q want %q", got, want)
	}
	if got, want := len(mustReadBytes(crypto.AliasDefaultKeyCipher)), 16; got != want {
		t.Fatalf("default cipher len: got %d want %d", got, want)
	}
	if got, want := len(mustReadBytes(crypto.AliasHMACKey)), 32; got != want {
		t.Fatalf("hmac len: got %d want %d", got, want)
	}

	priv, err := gmx509.ParsePKCS8UnecryptedPrivateKey(mustReadBytes(crypto.AliasDefaultSm2PrivateKey))
	if err != nil {
		t.Fatalf("parse sm2 priv: %v", err)
	}
	pub, err := gmx509.ParseSm2PublicKey(mustReadBytes(crypto.AliasDefaultSm2PublicKey))
	if err != nil {
		t.Fatalf("parse sm2 pub: %v", err)
	}
	if priv.PublicKey.X.Cmp(pub.X) != 0 || priv.PublicKey.Y.Cmp(pub.Y) != 0 {
		t.Fatalf("public key does not match private key")
	}
}

func TestRun_ForceOverwrites(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "seed.gmkv")
	const passphrase = "seed-test-passphrase"

	first := []string{"--out", out, "--passphrase", passphrase, "--key-id", "key-1"}
	if err := run(first, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("first run: %v", err)
	}

	second := []string{"--out", out, "--passphrase", passphrase, "--key-id", "key-2", "--force"}
	if err := run(second, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("second run: %v", err)
	}

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       out,
		Passphrase: passphrase,
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	entry, err := c.Read(context.Background(), container.KeyQuery{Alias: crypto.AliasDefaultKeyCipherID})
	if err != nil {
		t.Fatalf("read keyID alias: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(raw) != "key-2" {
		t.Fatalf("--force should overwrite, got keyId=%q", string(raw))
	}
}

func TestRun_MissingPassphrase(t *testing.T) {
	t.Setenv("GO_GM_PASSPHRASE", "")
	out := filepath.Join(t.TempDir(), "seed.gmkv")
	err := run([]string{"--out", out}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expect error when no passphrase provided")
	}
}

func TestRun_MissingOut(t *testing.T) {
	err := run([]string{"--passphrase", "x"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expect error when --out missing")
	}
}
