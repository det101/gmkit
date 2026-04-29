package crypto

import (
	"bytes"
	"strings"
	"testing"

	gmx509 "github.com/tjfoc/gmsm/x509"
)

func TestGenerateLocalSeed_Defaults(t *testing.T) {
	seed, err := GenerateLocalSeed(SeedOptions{})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	if got, want := len(seed.DefaultCipherKey), sm4DefaultKeyLen; got != want {
		t.Fatalf("default cipher key len: got %d want %d", got, want)
	}
	if got, want := len(seed.HMACKey), hmacDefaultKeyLen; got != want {
		t.Fatalf("hmac key len: got %d want %d", got, want)
	}
	if seed.DefaultAlias != defaultAlias {
		t.Fatalf("alias: got %q want %q", seed.DefaultAlias, defaultAlias)
	}
	if !strings.HasPrefix(seed.KeyID, "local-key-") {
		t.Fatalf("keyID prefix: got %q", seed.KeyID)
	}
	if !strings.HasPrefix(seed.DataKeyID, "local-datakey-") {
		t.Fatalf("dataKeyID prefix: got %q", seed.DataKeyID)
	}

	priv, err := gmx509.ParsePKCS8UnecryptedPrivateKey(seed.SM2PrivatePKCS8)
	if err != nil {
		t.Fatalf("parse sm2 priv: %v", err)
	}
	if priv == nil || priv.D == nil {
		t.Fatalf("parsed sm2 private key is nil/zero")
	}

	pub, err := gmx509.ParseSm2PublicKey(seed.SM2PublicX509)
	if err != nil {
		t.Fatalf("parse sm2 pub: %v", err)
	}
	if pub == nil || pub.X == nil {
		t.Fatalf("parsed sm2 public key is nil/zero")
	}
	if priv.PublicKey.X.Cmp(pub.X) != 0 || priv.PublicKey.Y.Cmp(pub.Y) != 0 {
		t.Fatalf("public key does not match private key")
	}
}

func TestGenerateLocalSeed_OptionsRespected(t *testing.T) {
	opts := SeedOptions{
		KeyID:        "tenant-a-key-1",
		DefaultAlias: "tenant-a-default",
		DataKeyID:    "tenant-a-datakey-1",
	}
	seed, err := GenerateLocalSeed(opts)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if seed.KeyID != opts.KeyID {
		t.Fatalf("keyID: got %q want %q", seed.KeyID, opts.KeyID)
	}
	if seed.DefaultAlias != opts.DefaultAlias {
		t.Fatalf("alias: got %q want %q", seed.DefaultAlias, opts.DefaultAlias)
	}
	if seed.DataKeyID != opts.DataKeyID {
		t.Fatalf("dataKeyID: got %q want %q", seed.DataKeyID, opts.DataKeyID)
	}
}

func TestGenerateLocalSeed_RandomnessAcrossCalls(t *testing.T) {
	a, err := GenerateLocalSeed(SeedOptions{})
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	b, err := GenerateLocalSeed(SeedOptions{})
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	if bytes.Equal(a.DefaultCipherKey, b.DefaultCipherKey) {
		t.Fatalf("cipher keys should differ across calls")
	}
	if bytes.Equal(a.HMACKey, b.HMACKey) {
		t.Fatalf("hmac keys should differ across calls")
	}
	if bytes.Equal(a.SM2PrivatePKCS8, b.SM2PrivatePKCS8) {
		t.Fatalf("sm2 private keys should differ across calls")
	}
}

func TestLocalSeed_AsKVMap(t *testing.T) {
	seed, err := GenerateLocalSeed(SeedOptions{})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	m := seed.AsKVMap()
	wantAliases := []string{
		AliasDefaultKeyCipherID,
		AliasDefaultKeyCipher,
		AliasDefaultAlias,
		AliasDefaultSm2PrivateKey,
		AliasDefaultSm2PublicKey,
		AliasDefaultDataKeyID,
		AliasHMACKey,
	}
	if got := len(m); got != len(wantAliases) {
		t.Fatalf("entry count: got %d want %d", got, len(wantAliases))
	}
	for _, alias := range wantAliases {
		v, ok := m[alias]
		if !ok {
			t.Fatalf("missing alias: %s", alias)
		}
		if len(v) == 0 {
			t.Fatalf("empty value for alias: %s", alias)
		}
	}

	if !bytes.Equal(m[AliasDefaultSm2PrivateKey], seed.SM2PrivatePKCS8) {
		t.Fatalf("sm2 private bytes do not match")
	}
	m[AliasDefaultSm2PrivateKey][0] ^= 0xFF
	if bytes.Equal(m[AliasDefaultSm2PrivateKey], seed.SM2PrivatePKCS8) {
		t.Fatalf("AsKVMap should return a defensive copy of byte slices")
	}
}
