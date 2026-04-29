package crypto

import (
	"fmt"

	"github.com/det101/gmkit/container"
)

// CryptoConfig controls crypto provider selection.
type CryptoConfig struct {
	Mode          Mode
	AllowFallback bool
}

// RuntimeConfig combines container and crypto selection in one place.
type RuntimeConfig struct {
	Container container.ContainerConfig
	Provider  CryptoConfig
}

// Validate checks minimal provider config correctness.
func (c CryptoConfig) Validate() error {
	switch c.Mode {
	case "", ModeLegacy, ModeGM, ModeHSM:
		return nil
	default:
		return fmt.Errorf("unsupported crypto mode: %s", c.Mode)
	}
}
