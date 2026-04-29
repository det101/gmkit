package crypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/det101/gmkit/container"

	gmsm2 "github.com/tjfoc/gmsm/sm2"
)

const testProviderPassphrase = "gm-provider-test-passphrase"

func newSeededContainer(t *testing.T) (*container.LocalKVContainer, *LocalSeed) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "seed.gmkv")

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       path,
		Passphrase: testProviderPassphrase,
	})
	if err != nil {
		t.Fatalf("new container: %v", err)
	}

	seed, err := GenerateLocalSeed(SeedOptions{
		KeyID:        "gm-test-key",
		DefaultAlias: "gm-test-default",
		DataKeyID:    "gm-test-datakey",
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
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
	return c, seed
}

func newProvider(t *testing.T) (*GMProvider, *LocalSeed) {
	t.Helper()
	c, seed := newSeededContainer(t)
	p, err := NewGMProvider(context.Background(), c)
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	return p, seed
}

func TestGMProvider_LoadsIdentifiers(t *testing.T) {
	p, seed := newProvider(t)
	info := p.Info()
	if info.KeyID != seed.KeyID || info.Alias != seed.DefaultAlias || info.DataKeyID != seed.DataKeyID {
		t.Fatalf("info mismatch: got %+v want keyID=%s alias=%s dataKeyID=%s",
			info, seed.KeyID, seed.DefaultAlias, seed.DataKeyID)
	}
	if got := p.HMACKey(); !bytes.Equal(got, seed.HMACKey) {
		t.Fatalf("hmac key mismatch")
	}
	hk := p.HMACKey()
	hk[0] ^= 0xFF
	if bytes.Equal(p.HMACKey(), hk) {
		t.Fatalf("HMACKey() should return a defensive copy")
	}
}

func TestGMProvider_Hash(t *testing.T) {
	p, _ := newProvider(t)
	digest, err := p.Hash([]byte("abc"))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if len(digest) != 32 {
		t.Fatalf("sm3 digest len: got %d want 32", len(digest))
	}
}

func TestGMProvider_SignVerifyDefault(t *testing.T) {
	p, _ := newProvider(t)
	msg := []byte("payload-default")

	sig, err := p.Sign(msg, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := p.Verify(msg, sig, nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Fatalf("verify(default keys) should succeed")
	}

	tampered := append([]byte(nil), msg...)
	tampered[0] ^= 0xFF
	ok, err = p.Verify(tampered, sig, nil)
	if err != nil {
		t.Fatalf("verify tampered: %v", err)
	}
	if ok {
		t.Fatalf("verify(tampered) must fail")
	}
}

func TestGMProvider_SignVerifyExternalKeys(t *testing.T) {
	p, _ := newProvider(t)

	other, err := gmsm2.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate sm2: %v", err)
	}

	msg := []byte("payload-external")
	sig, err := p.Sign(msg, other)
	if err != nil {
		t.Fatalf("sign(other): %v", err)
	}
	ok, err := p.Verify(msg, sig, &other.PublicKey)
	if err != nil {
		t.Fatalf("verify(other): %v", err)
	}
	if !ok {
		t.Fatalf("verify with externally provided keys must succeed")
	}

	if ok, _ := p.Verify(msg, sig, nil); ok {
		t.Fatalf("verify(default pub) on external sig must fail")
	}
}

func TestGMProvider_EncryptDecryptDefault_NonceEmbedded(t *testing.T) {
	p, _ := newProvider(t)
	plain := []byte("hello sm4-gcm")

	ct, err := p.Encrypt(plain, nil, nil)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatalf("ciphertext should differ from plaintext")
	}
	if len(ct) <= len(plain) {
		t.Fatalf("ciphertext should at least include nonce + tag overhead")
	}

	got, err := p.Decrypt(ct, nil, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted mismatch: got %q want %q", got, plain)
	}
}

func TestGMProvider_EncryptDecryptExplicitIV(t *testing.T) {
	p, _ := newProvider(t)
	plain := []byte("hello explicit iv")

	iv := bytes.Repeat([]byte{0xAB}, 12)
	ct, err := p.Encrypt(plain, nil, iv)
	if err != nil {
		t.Fatalf("encrypt(iv): %v", err)
	}

	got, err := p.Decrypt(ct, nil, iv)
	if err != nil {
		t.Fatalf("decrypt(iv): %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("explicit iv round-trip failed")
	}

	if _, err := p.Decrypt(ct, nil, bytes.Repeat([]byte{0x00}, 12)); err == nil {
		t.Fatalf("decrypt with wrong iv must fail")
	}
}

func TestGMProvider_EncryptRejectsBadIVLen(t *testing.T) {
	p, _ := newProvider(t)
	if _, err := p.Encrypt([]byte("x"), nil, bytes.Repeat([]byte{0}, 8)); err == nil {
		t.Fatalf("encrypt with 8-byte iv should fail")
	}
}

func TestGMProvider_NewProviderFactory(t *testing.T) {
	c, _ := newSeededContainer(t)

	p, err := NewProvider(context.Background(), CryptoConfig{Mode: ModeGM}, c)
	if err != nil {
		t.Fatalf("factory(gm): %v", err)
	}
	if p.Mode() != ModeGM {
		t.Fatalf("mode: got %s want %s", p.Mode(), ModeGM)
	}

	if _, err := NewProvider(context.Background(), CryptoConfig{Mode: ModeLegacy}, c); err == nil {
		t.Fatalf("factory(legacy) should report not implemented")
	}
}

func TestGMProvider_NewGMProvider_NilContainer(t *testing.T) {
	if _, err := NewGMProvider(context.Background(), nil); err == nil {
		t.Fatalf("expect error when container is nil")
	}
}
