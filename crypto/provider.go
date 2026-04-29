package crypto

import (
	stdcrypto "crypto"
)

// CryptoProvider is the unified crypto interface.
type CryptoProvider interface {
	Mode() Mode
	Hash(data []byte) ([]byte, error)
	Sign(data []byte, privateKey stdcrypto.PrivateKey) ([]byte, error)
	Verify(data []byte, signature []byte, publicKey stdcrypto.PublicKey) (bool, error)
	Encrypt(plain []byte, key []byte, iv []byte) ([]byte, error)
	Decrypt(ciphertext []byte, key []byte, iv []byte) ([]byte, error)
}
