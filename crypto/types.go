package crypto

import (
	"crypto/tls"
	"crypto/x509"
)

// Mode controls which crypto stack is active.
type Mode string

const (
	ModeLegacy Mode = "legacy"
	ModeGM     Mode = "gm"
	ModeHSM    Mode = "hsm"
)

// TLSMaterials carries minimal inputs for TLS setup.
type TLSMaterials struct {
	KeyPair tls.Certificate
	RootCAs *x509.CertPool
}
