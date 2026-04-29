package crypto

import (
	"context"
	"errors"
	"fmt"

	"github.com/det101/gmkit/container"
)

// NewProvider returns the CryptoProvider matching cfg.Mode, eagerly loading
// any required key material from the supplied KeyContainer.
//
// The container is consulted only during construction; the returned provider
// caches all key material it needs in memory.
func NewProvider(ctx context.Context, cfg CryptoConfig, c container.KeyContainer) (CryptoProvider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Mode {
	case ModeGM, "":
		if c == nil {
			return nil, errors.New("crypto: gm mode requires a key container")
		}
		return NewGMProvider(ctx, c)
	case ModeLegacy:
		return nil, errors.New("crypto: legacy provider not implemented yet")
	case ModeHSM:
		return nil, errors.New("crypto: hsm provider not implemented yet")
	default:
		return nil, fmt.Errorf("crypto: unsupported mode: %s", cfg.Mode)
	}
}
