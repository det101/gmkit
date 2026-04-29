package container

import (
	"errors"
	"fmt"
)

// LocalKVConfig defines local SM4-GCM encrypted key-value container options.
type LocalKVConfig struct {
	Path       string
	Passphrase string
}

// KMSConfig defines remote KMS key container options.
type KMSConfig struct {
	Endpoint string
	Project  string
	Keyring  string
}

// HSMConfig defines HSM key container options.
type HSMConfig struct {
	ModulePath string
	SlotID     string
	TokenLabel string
}

// ContainerConfig defines runtime key container selection.
type ContainerConfig struct {
	Type    ContainerType
	LocalKV LocalKVConfig
	KMS     KMSConfig
	HSM     HSMConfig
}

// Validate checks minimal config correctness.
func (c ContainerConfig) Validate() error {
	switch c.Type {
	case ContainerTypeLocalKV:
		if c.LocalKV.Path == "" {
			return errors.New("local kv path is empty")
		}
		if c.LocalKV.Passphrase == "" {
			return errors.New("local kv passphrase is empty")
		}
		return nil
	case ContainerTypeKMS:
		if c.KMS.Endpoint == "" {
			return errors.New("kms endpoint is empty")
		}
		return nil
	case ContainerTypeHSM:
		if c.HSM.ModulePath == "" {
			return errors.New("hsm module path is empty")
		}
		return nil
	default:
		return fmt.Errorf("unsupported container type: %s", c.Type)
	}
}
