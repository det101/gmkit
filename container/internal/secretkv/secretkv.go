// Package secretkv provides an SM4-GCM encrypted key-value file format.
//
// The on-disk layout is a self-describing JSON envelope whose ciphertext is
// the AEAD-protected JSON encoding of an in-memory string-to-bytes map.
package secretkv

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/tjfoc/gmsm/sm4"
	"golang.org/x/crypto/argon2"
)

const (
	fileMagic     = "GMKV"
	fileVersion   = 1
	aeadAAD       = "GMKV|v1"
	sm4KeyLen     = 16
	gcmNonceSize  = 12
	defaultArgonT = 3
	defaultArgonM = 64 * 1024
	defaultArgonP = 4
	saltLen       = 16
)

// ErrIncorrectPassword indicates the passphrase failed to decrypt the file.
var ErrIncorrectPassword = errors.New("secretkv: incorrect passphrase")

// ErrCorrupted indicates the file format is invalid.
var ErrCorrupted = errors.New("secretkv: file corrupted")

// KDFParams configures Argon2id key derivation.
type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
}

// DefaultKDFParams returns recommended Argon2id parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{Time: defaultArgonT, Memory: defaultArgonM, Threads: defaultArgonP}
}

// envelope is the JSON wrapper persisted on disk.
type envelope struct {
	Magic         string    `json:"magic"`
	Version       int       `json:"version"`
	KDF           kdfHeader `json:"kdf"`
	AEAD          string    `json:"aead"`
	NonceB64      string    `json:"nonceB64"`
	CiphertextB64 string    `json:"ciphertextB64"`
}

type kdfHeader struct {
	Algo    string `json:"algo"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	SaltB64 string `json:"saltB64"`
}

// Load reads the file at path and decrypts it with passphrase.
//
// If the file does not exist, an empty map is returned (suitable for first
// use). The returned KDFParams reflect the parameters embedded in the file
// (or the defaults when the file is freshly initialized).
func Load(path, passphrase string) (map[string][]byte, KDFParams, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string][]byte{}, DefaultKDFParams(), nil
		}
		return nil, KDFParams{}, fmt.Errorf("read kv file: %w", err)
	}

	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, KDFParams{}, fmt.Errorf("%w: invalid envelope: %v", ErrCorrupted, err)
	}
	if env.Magic != fileMagic || env.Version != fileVersion {
		return nil, KDFParams{}, fmt.Errorf("%w: unsupported magic/version", ErrCorrupted)
	}
	if env.KDF.Algo != "argon2id" {
		return nil, KDFParams{}, fmt.Errorf("%w: unsupported KDF: %s", ErrCorrupted, env.KDF.Algo)
	}
	if env.AEAD != "sm4-gcm" {
		return nil, KDFParams{}, fmt.Errorf("%w: unsupported AEAD: %s", ErrCorrupted, env.AEAD)
	}

	salt, err := base64.StdEncoding.DecodeString(env.KDF.SaltB64)
	if err != nil || len(salt) == 0 {
		return nil, KDFParams{}, fmt.Errorf("%w: invalid salt", ErrCorrupted)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil || len(nonce) != gcmNonceSize {
		return nil, KDFParams{}, fmt.Errorf("%w: invalid nonce", ErrCorrupted)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil || len(ciphertext) == 0 {
		return nil, KDFParams{}, fmt.Errorf("%w: invalid ciphertext", ErrCorrupted)
	}

	kdf := KDFParams{Time: env.KDF.Time, Memory: env.KDF.Memory, Threads: env.KDF.Threads}
	key := deriveKey(passphrase, salt, kdf)
	gcm, err := newSM4GCM(key)
	if err != nil {
		return nil, KDFParams{}, err
	}

	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(aeadAAD))
	if err != nil {
		return nil, KDFParams{}, ErrIncorrectPassword
	}

	var entries map[string][]byte
	if err := json.Unmarshal(plain, &entries); err != nil {
		return nil, KDFParams{}, fmt.Errorf("%w: invalid plaintext json: %v", ErrCorrupted, err)
	}
	if entries == nil {
		entries = map[string][]byte{}
	}
	return entries, kdf, nil
}

// Save atomically writes entries to the file at path, encrypted with
// passphrase using the provided KDFParams.
func Save(path, passphrase string, entries map[string][]byte, kdf KDFParams) error {
	if entries == nil {
		entries = map[string][]byte{}
	}
	if kdf == (KDFParams{}) {
		kdf = DefaultKDFParams()
	}

	plain, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("marshal entries: %w", err)
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	key := deriveKey(passphrase, salt, kdf)
	gcm, err := newSM4GCM(key)
	if err != nil {
		return err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte(aeadAAD))

	env := envelope{
		Magic:   fileMagic,
		Version: fileVersion,
		KDF: kdfHeader{
			Algo:    "argon2id",
			Time:    kdf.Time,
			Memory:  kdf.Memory,
			Threads: kdf.Threads,
			SaltB64: base64.StdEncoding.EncodeToString(salt),
		},
		AEAD:          "sm4-gcm",
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}

	return atomicWrite(path, out)
}

func deriveKey(passphrase string, salt []byte, p KDFParams) []byte {
	if p.Time == 0 {
		p.Time = defaultArgonT
	}
	if p.Memory == 0 {
		p.Memory = defaultArgonM
	}
	if p.Threads == 0 {
		p.Threads = defaultArgonP
	}
	return argon2.IDKey([]byte(passphrase), salt, p.Time, p.Memory, p.Threads, sm4KeyLen)
}

func newSM4GCM(key []byte) (cipher.AEAD, error) {
	block, err := sm4.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new sm4 cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new sm4-gcm: %w", err)
	}
	return gcm, nil
}

func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir parent: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".kv-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp: %w", err)
	}
	return nil
}
