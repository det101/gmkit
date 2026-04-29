package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"

	gmsm2 "github.com/tjfoc/gmsm/sm2"
	gmx509 "github.com/tjfoc/gmsm/x509"
)

const (
	sm4DefaultKeyLen  = 16
	hmacDefaultKeyLen = 32

	defaultAlias = "local-default"
)

// Alias names used when persisting a LocalSeed into a local_kv container.
// They mirror the property names produced by the legacy
// generate-kms-local-config.sh script so downstream consumers can keep the
// same key naming conventions.
const (
	AliasDefaultKeyCipherID   = "kms.local.defaultKeyCipher.id"
	AliasDefaultKeyCipher     = "kms.local.defaultKeyCipher"
	AliasDefaultAlias         = "kms.local.defaultAlias"
	AliasDefaultSm2PrivateKey = "kms.local.defaultSm2PrivateKey"
	AliasDefaultSm2PublicKey  = "kms.local.defaultSm2PublicKey"
	AliasDefaultDataKeyID     = "kms.local.defaultDataKeyId"
	AliasHMACKey              = "kms.local.hmacKey"
)

// LocalSeed bundles the random material a local_kv container needs to be
// bootstrapped with a fresh local-GM key set.
//
// All byte slices are raw (not base64). Persist them as-is into the local_kv
// container; presentation/encoding is the consumer's choice.
type LocalSeed struct {
	KeyID            string
	DefaultAlias     string
	DataKeyID        string
	SM2PrivatePKCS8  []byte
	SM2PublicX509    []byte
	DefaultCipherKey []byte
	HMACKey          []byte
}

// SeedOptions controls deterministic identifiers in GenerateLocalSeed. Empty
// fields are populated with random or default values.
type SeedOptions struct {
	KeyID        string
	DefaultAlias string
	DataKeyID    string
}

// GenerateLocalSeed produces all key material required to seed a fresh
// local_kv container, mirroring the legacy generate-kms-local-config.sh
// script (SM2 keypair + SM4 default cipher + HMAC key + identifiers).
func GenerateLocalSeed(opts SeedOptions) (*LocalSeed, error) {
	priv, err := gmsm2.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate sm2 key: %w", err)
	}
	privDER, err := gmx509.MarshalSm2UnecryptedPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal sm2 private key (pkcs8): %w", err)
	}
	pubDER, err := gmx509.MarshalSm2PublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal sm2 public key (x509): %w", err)
	}

	cipherKey, err := randomBytes(rand.Reader, sm4DefaultKeyLen)
	if err != nil {
		return nil, fmt.Errorf("generate sm4 cipher key: %w", err)
	}
	hmacKey, err := randomBytes(rand.Reader, hmacDefaultKeyLen)
	if err != nil {
		return nil, fmt.Errorf("generate hmac key: %w", err)
	}

	keyID := opts.KeyID
	if keyID == "" {
		suffix, err := randomHex(rand.Reader, 4)
		if err != nil {
			return nil, fmt.Errorf("random key id: %w", err)
		}
		keyID = "local-key-" + suffix
	}
	dataKeyID := opts.DataKeyID
	if dataKeyID == "" {
		suffix, err := randomHex(rand.Reader, 4)
		if err != nil {
			return nil, fmt.Errorf("random data key id: %w", err)
		}
		dataKeyID = "local-datakey-" + suffix
	}
	alias := opts.DefaultAlias
	if alias == "" {
		alias = defaultAlias
	}

	return &LocalSeed{
		KeyID:            keyID,
		DefaultAlias:     alias,
		DataKeyID:        dataKeyID,
		SM2PrivatePKCS8:  privDER,
		SM2PublicX509:    pubDER,
		DefaultCipherKey: cipherKey,
		HMACKey:          hmacKey,
	}, nil
}

// AsKVMap returns alias -> raw bytes pairs ready to be written into a local_kv
// container. The returned map is independent of the receiver; callers may
// mutate it freely.
func (s *LocalSeed) AsKVMap() map[string][]byte {
	if s == nil {
		return nil
	}
	out := make(map[string][]byte, 7)
	out[AliasDefaultKeyCipherID] = []byte(s.KeyID)
	out[AliasDefaultKeyCipher] = clone(s.DefaultCipherKey)
	out[AliasDefaultAlias] = []byte(s.DefaultAlias)
	out[AliasDefaultSm2PrivateKey] = clone(s.SM2PrivatePKCS8)
	out[AliasDefaultSm2PublicKey] = clone(s.SM2PublicX509)
	out[AliasDefaultDataKeyID] = []byte(s.DataKeyID)
	out[AliasHMACKey] = clone(s.HMACKey)
	return out
}

func clone(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func randomBytes(r io.Reader, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func randomHex(r io.Reader, n int) (string, error) {
	buf, err := randomBytes(r, n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
