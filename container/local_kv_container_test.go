package container

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
)

const testKVPassphrase = "kv-test-passphrase"

func newTestLocalKV(t *testing.T) (*LocalKVContainer, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "store.kv")
	c, err := NewLocalKVContainer(LocalKVConfig{
		Path:       path,
		Passphrase: testKVPassphrase,
	})
	if err != nil {
		t.Fatalf("new container: %v", err)
	}
	return c, path
}

func TestLocalKVContainer_WriteReadDeleteList(t *testing.T) {
	c, _ := newTestLocalKV(t)
	ctx := context.Background()

	cases := map[string][]byte{
		"alpha": []byte("hello"),
		"BETA":  {0x00, 0x01, 0x02, 0x03},
		"gamma": []byte("中文测试"),
	}

	for alias, value := range cases {
		err := c.Write(ctx, KeyWriteRequest{
			Alias:     alias,
			KeyBase64: base64.StdEncoding.EncodeToString(value),
		})
		if err != nil {
			t.Fatalf("write %s: %v", alias, err)
		}
	}

	for alias, value := range cases {
		entry, err := c.Read(ctx, KeyQuery{Alias: alias})
		if err != nil {
			t.Fatalf("read %s: %v", alias, err)
		}
		decoded, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
		if err != nil {
			t.Fatalf("decode %s: %v", alias, err)
		}
		if string(decoded) != string(value) {
			t.Fatalf("alias=%s: got %x want %x", alias, decoded, value)
		}
	}

	metas, err := c.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(metas) != len(cases) {
		t.Fatalf("expect %d entries, got %d", len(cases), len(metas))
	}

	if _, err := c.Read(ctx, KeyQuery{Alias: "beta"}); err != nil {
		t.Fatalf("expect case-insensitive hit on beta: %v", err)
	}

	if err := c.Delete(ctx, "BETA"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := c.Read(ctx, KeyQuery{Alias: "beta"}); !errors.Is(err, ErrAliasNotFound) {
		t.Fatalf("expect ErrAliasNotFound after delete, got %v", err)
	}
}

func TestLocalKVContainer_PersistsAcrossInstances(t *testing.T) {
	c1, path := newTestLocalKV(t)
	ctx := context.Background()

	want := []byte("persistent-value")
	if err := c1.Write(ctx, KeyWriteRequest{
		Alias:     "myKey",
		KeyBase64: base64.StdEncoding.EncodeToString(want),
	}); err != nil {
		t.Fatalf("write: %v", err)
	}

	c2, err := NewLocalKVContainer(LocalKVConfig{
		Path:       path,
		Passphrase: testKVPassphrase,
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}

	entry, err := c2.Read(ctx, KeyQuery{Alias: "myKey"})
	if err != nil {
		t.Fatalf("read after reopen: %v", err)
	}
	got, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestLocalKVContainer_WrongPassphrase(t *testing.T) {
	c, path := newTestLocalKV(t)
	ctx := context.Background()
	if err := c.Write(ctx, KeyWriteRequest{
		Alias:     "k",
		KeyBase64: base64.StdEncoding.EncodeToString([]byte("v")),
	}); err != nil {
		t.Fatalf("write: %v", err)
	}

	if _, err := NewLocalKVContainer(LocalKVConfig{
		Path:       path,
		Passphrase: "bad-passphrase",
	}); err == nil {
		t.Fatalf("expect error for wrong passphrase")
	}
}

func TestLocalKVContainer_DeleteMissingAlias(t *testing.T) {
	c, _ := newTestLocalKV(t)
	if err := c.Delete(context.Background(), "missing"); !errors.Is(err, ErrAliasNotFound) {
		t.Fatalf("expect ErrAliasNotFound, got %v", err)
	}
}
