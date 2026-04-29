package container

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// KMSContainer is a placeholder implementation for remote KMS backend.
type KMSContainer struct {
	config KMSConfig
}

// NewKMSContainer creates a kms key container with minimal validation.
func NewKMSContainer(cfg KMSConfig) (*KMSContainer, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("kms endpoint is empty")
	}
	return &KMSContainer{config: cfg}, nil
}

func (c *KMSContainer) ContainerType() ContainerType {
	return ContainerTypeKMS
}

func (c *KMSContainer) Read(ctx context.Context, query KeyQuery) (*KeyEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("kms read is not implemented, endpoint=%s, keyID=%s, alias=%s", c.config.Endpoint, query.KeyID, query.Alias)
}

func (c *KMSContainer) Write(ctx context.Context, req KeyWriteRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("kms write is not implemented, endpoint=%s, keyID=%s, alias=%s", c.config.Endpoint, req.KeyID, req.Alias)
}
