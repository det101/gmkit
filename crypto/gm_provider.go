package crypto

import (
	"context"
	stdcrypto "crypto"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/det101/gmkit/container"

	gmsm2 "github.com/tjfoc/gmsm/sm2"
	"github.com/tjfoc/gmsm/sm3"
	"github.com/tjfoc/gmsm/sm4"
	gmx509 "github.com/tjfoc/gmsm/x509"
)

const (
	sm4GCMNonceSize = 12
)

// GMProvider implements CryptoProvider with the tjfoc/gmsm stack:
//   - Hash    : SM3
//   - Sign    : SM2 (PKCS#8 DER private key, default UID baked in tjfoc)
//   - Verify  : SM2 (X.509 DER public key)
//   - Encrypt : SM4-GCM
//   - Decrypt : SM4-GCM
//
// Default keys are loaded from a KeyContainer at construction time and cached
// in memory for the lifetime of the provider; subsequent algorithm calls do
// not touch the container.
type GMProvider struct {
	keyID     string
	alias     string
	dataKeyID string

	sm2Priv *gmsm2.PrivateKey
	sm2Pub  *gmsm2.PublicKey
	sm4Key  []byte
	hmacKey []byte
}

// GMProviderInfo exposes the non-secret identifiers loaded from the container,
// useful for logging/audit.
type GMProviderInfo struct {
	KeyID     string
	Alias     string
	DataKeyID string
}

// NewGMProvider eagerly loads the default GM key set from the container and
// returns a ready-to-use provider. The container is only used during
// construction; the provider holds its own copies thereafter.
func NewGMProvider(ctx context.Context, c container.KeyContainer) (*GMProvider, error) {
	if c == nil {
		return nil, errors.New("crypto: nil key container")
	}

	keyID, err := readString(ctx, c, AliasDefaultKeyCipherID)
	if err != nil {
		return nil, err
	}
	alias, err := readString(ctx, c, AliasDefaultAlias)
	if err != nil {
		return nil, err
	}
	dataKeyID, err := readString(ctx, c, AliasDefaultDataKeyID)
	if err != nil {
		return nil, err
	}

	sm4Key, err := readBytes(ctx, c, AliasDefaultKeyCipher)
	if err != nil {
		return nil, err
	}
	if len(sm4Key) != sm4.BlockSize {
		return nil, fmt.Errorf("crypto: %s expects %d bytes, got %d", AliasDefaultKeyCipher, sm4.BlockSize, len(sm4Key))
	}
	hmacKey, err := readBytes(ctx, c, AliasHMACKey)
	if err != nil {
		return nil, err
	}

	privDER, err := readBytes(ctx, c, AliasDefaultSm2PrivateKey)
	if err != nil {
		return nil, err
	}
	priv, err := gmx509.ParsePKCS8UnecryptedPrivateKey(privDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse sm2 private key: %w", err)
	}

	pubDER, err := readBytes(ctx, c, AliasDefaultSm2PublicKey)
	if err != nil {
		return nil, err
	}
	pub, err := gmx509.ParseSm2PublicKey(pubDER)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse sm2 public key: %w", err)
	}

	return &GMProvider{
		keyID:     keyID,
		alias:     alias,
		dataKeyID: dataKeyID,
		sm2Priv:   priv,
		sm2Pub:    pub,
		sm4Key:    sm4Key,
		hmacKey:   hmacKey,
	}, nil
}

// Mode reports the active crypto stack.
func (p *GMProvider) Mode() Mode { return ModeGM }

// Info returns non-secret identifiers loaded from the container.
func (p *GMProvider) Info() GMProviderInfo {
	return GMProviderInfo{KeyID: p.keyID, Alias: p.alias, DataKeyID: p.dataKeyID}
}

// HMACKey returns a defensive copy of the HMAC key cached from the container.
// The key itself is sensitive; callers must not log it.
func (p *GMProvider) HMACKey() []byte {
	out := make([]byte, len(p.hmacKey))
	copy(out, p.hmacKey)
	return out
}

// Hash returns SM3(data).
func (p *GMProvider) Hash(data []byte) ([]byte, error) {
	return sm3.Sm3Sum(data), nil
}

// Sign computes an SM2 signature over data. When privateKey is nil the cached
// default private key is used; otherwise privateKey must be a *sm2.PrivateKey.
func (p *GMProvider) Sign(data []byte, privateKey stdcrypto.PrivateKey) ([]byte, error) {
	priv, err := p.resolvePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return priv.Sign(rand.Reader, data, nil)
}

// Verify checks an SM2 signature over data. When publicKey is nil the cached
// default public key is used; otherwise publicKey must be a *sm2.PublicKey.
func (p *GMProvider) Verify(data, signature []byte, publicKey stdcrypto.PublicKey) (bool, error) {
	pub, err := p.resolvePublicKey(publicKey)
	if err != nil {
		return false, err
	}
	return pub.Verify(data, signature), nil
}

// Encrypt SM4-GCM encrypts plain.
//
// Behaviour:
//   - key  : empty -> use cached default SM4 key; otherwise must be 16 bytes.
//   - iv   : empty -> generate a random 12-byte nonce; the resulting output
//            becomes nonce||ciphertext||tag so that the receiver can use
//            Decrypt with iv=nil. When iv is provided it must be 12 bytes,
//            and the output is the bare ciphertext||tag.
func (p *GMProvider) Encrypt(plain, key, iv []byte) ([]byte, error) {
	aead, err := p.newSM4GCM(key)
	if err != nil {
		return nil, err
	}

	if len(iv) == 0 {
		nonce := make([]byte, aead.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, fmt.Errorf("crypto: generate nonce: %w", err)
		}
		ct := aead.Seal(nil, nonce, plain, nil)
		out := make([]byte, 0, len(nonce)+len(ct))
		out = append(out, nonce...)
		out = append(out, ct...)
		return out, nil
	}

	if len(iv) != aead.NonceSize() {
		return nil, fmt.Errorf("crypto: iv must be %d bytes for sm4-gcm, got %d", aead.NonceSize(), len(iv))
	}
	return aead.Seal(nil, iv, plain, nil), nil
}

// Decrypt SM4-GCM decrypts ciphertext. Mirrors Encrypt regarding key/iv:
//   - key  : empty -> cached default SM4 key.
//   - iv   : empty -> first NonceSize bytes of ciphertext are taken as iv.
func (p *GMProvider) Decrypt(ciphertext, key, iv []byte) ([]byte, error) {
	aead, err := p.newSM4GCM(key)
	if err != nil {
		return nil, err
	}

	if len(iv) == 0 {
		if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
			return nil, errors.New("crypto: ciphertext too short for sm4-gcm envelope")
		}
		nonce := ciphertext[:aead.NonceSize()]
		body := ciphertext[aead.NonceSize():]
		return aead.Open(nil, nonce, body, nil)
	}

	if len(iv) != aead.NonceSize() {
		return nil, fmt.Errorf("crypto: iv must be %d bytes for sm4-gcm, got %d", aead.NonceSize(), len(iv))
	}
	return aead.Open(nil, iv, ciphertext, nil)
}

func (p *GMProvider) newSM4GCM(key []byte) (cipher.AEAD, error) {
	if len(key) == 0 {
		key = p.sm4Key
	}
	if len(key) != sm4.BlockSize {
		return nil, fmt.Errorf("crypto: sm4 key must be %d bytes, got %d", sm4.BlockSize, len(key))
	}
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: new sm4 cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: new sm4-gcm: %w", err)
	}
	return aead, nil
}

func (p *GMProvider) resolvePrivateKey(in stdcrypto.PrivateKey) (*gmsm2.PrivateKey, error) {
	if in == nil {
		if p.sm2Priv == nil {
			return nil, errors.New("crypto: no sm2 private key available")
		}
		return p.sm2Priv, nil
	}
	priv, ok := in.(*gmsm2.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("crypto: gm provider expects *sm2.PrivateKey, got %T", in)
	}
	return priv, nil
}

func (p *GMProvider) resolvePublicKey(in stdcrypto.PublicKey) (*gmsm2.PublicKey, error) {
	if in == nil {
		if p.sm2Pub == nil {
			return nil, errors.New("crypto: no sm2 public key available")
		}
		return p.sm2Pub, nil
	}
	pub, ok := in.(*gmsm2.PublicKey)
	if !ok {
		return nil, fmt.Errorf("crypto: gm provider expects *sm2.PublicKey, got %T", in)
	}
	return pub, nil
}

func readBytes(ctx context.Context, c container.KeyContainer, alias string) ([]byte, error) {
	entry, err := c.Read(ctx, container.KeyQuery{Alias: alias})
	if err != nil {
		return nil, fmt.Errorf("crypto: read %s: %w", alias, err)
	}
	if entry.KeyBase64 == "" {
		return nil, fmt.Errorf("crypto: %s is empty", alias)
	}
	raw, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
	if err != nil {
		return nil, fmt.Errorf("crypto: decode %s: %w", alias, err)
	}
	return raw, nil
}

func readString(ctx context.Context, c container.KeyContainer, alias string) (string, error) {
	raw, err := readBytes(ctx, c, alias)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
