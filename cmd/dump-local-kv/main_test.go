package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/det101/gmkit/container"
	"github.com/det101/gmkit/crypto"
)

const testPassphrase = "dump-test-passphrase"

func seedTempKV(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "seed.gmkv")

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       path,
		Passphrase: testPassphrase,
	})
	if err != nil {
		t.Fatalf("new container: %v", err)
	}

	seed, err := crypto.GenerateLocalSeed(crypto.SeedOptions{
		KeyID:        "k-test",
		DefaultAlias: "a-test",
		DataKeyID:    "dk-test",
	})
	if err != nil {
		t.Fatalf("generate seed: %v", err)
	}
	for alias, value := range seed.AsKVMap() {
		err := c.Write(context.Background(), container.KeyWriteRequest{
			Alias:     alias,
			KeyBase64: base64.StdEncoding.EncodeToString(value),
		})
		if err != nil {
			t.Fatalf("write %s: %v", alias, err)
		}
	}
	return path
}

func TestRun_TextListWithoutKey(t *testing.T) {
	path := seedTempKV(t)

	var stdout, stderr bytes.Buffer
	err := run([]string{"--in", path, "--passphrase", testPassphrase}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v\nstderr=%s", err, stderr.String())
	}
	out := stdout.String()
	for _, alias := range []string{
		crypto.AliasDefaultKeyCipherID,
		crypto.AliasDefaultKeyCipher,
		crypto.AliasDefaultAlias,
		crypto.AliasDefaultSm2PrivateKey,
		crypto.AliasDefaultSm2PublicKey,
		crypto.AliasDefaultDataKeyID,
		crypto.AliasHMACKey,
	} {
		if !strings.Contains(out, alias) {
			t.Fatalf("expect alias %q in output:\n%s", alias, out)
		}
	}
	if strings.Contains(out, "BASE64") {
		t.Fatalf("default run should not print key bytes")
	}
}

func TestRun_JSONShowKey(t *testing.T) {
	path := seedTempKV(t)

	var stdout, stderr bytes.Buffer
	err := run([]string{"--in", path, "--passphrase", testPassphrase, "--format", "json", "--show-key"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v\nstderr=%s", err, stderr.String())
	}

	var views []entryView
	if err := json.Unmarshal(stdout.Bytes(), &views); err != nil {
		t.Fatalf("unmarshal json: %v\nout=%s", err, stdout.String())
	}
	if len(views) != 7 {
		t.Fatalf("entries: got %d want 7", len(views))
	}
	for _, v := range views {
		if v.KeyBase64 == "" {
			t.Fatalf("--show-key should populate KeyBase64 for %s", v.Alias)
		}
		raw, err := base64.StdEncoding.DecodeString(v.KeyBase64)
		if err != nil {
			t.Fatalf("invalid base64 for %s: %v", v.Alias, err)
		}
		if len(raw) != v.Length {
			t.Fatalf("alias %s length mismatch: meta=%d raw=%d", v.Alias, v.Length, len(raw))
		}
	}
}

func TestRun_SingleAlias(t *testing.T) {
	path := seedTempKV(t)

	var stdout, stderr bytes.Buffer
	err := run([]string{
		"--in", path,
		"--passphrase", testPassphrase,
		"--alias", crypto.AliasDefaultAlias,
		"--format", "json",
		"--show-key",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v\nstderr=%s", err, stderr.String())
	}

	var views []entryView
	if err := json.Unmarshal(stdout.Bytes(), &views); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(views) != 1 {
		t.Fatalf("alias filter: got %d want 1", len(views))
	}
	raw, _ := base64.StdEncoding.DecodeString(views[0].KeyBase64)
	if string(raw) != "a-test" {
		t.Fatalf("expect default alias bytes to spell %q, got %q", "a-test", string(raw))
	}
}

func TestRun_WrongPassphrase(t *testing.T) {
	path := seedTempKV(t)
	err := run([]string{"--in", path, "--passphrase", "wrong"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expect error for wrong passphrase")
	}
}

func TestRun_InvalidFormat(t *testing.T) {
	path := seedTempKV(t)
	err := run([]string{"--in", path, "--passphrase", testPassphrase, "--format", "yaml"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expect error for unsupported format")
	}
}

func TestRun_MissingIn(t *testing.T) {
	err := run([]string{"--passphrase", testPassphrase}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil {
		t.Fatalf("expect error when --in missing")
	}
}
