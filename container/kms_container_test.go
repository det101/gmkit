package container

import (
	"context"
	"testing"
)

func TestNewKMSContainerValidation(t *testing.T) {
	_, err := NewKMSContainer(KMSConfig{})
	if err == nil {
		t.Fatalf("expected error for empty endpoint")
	}

	c, err := NewKMSContainer(KMSConfig{
		Endpoint: "https://kms.example.com",
		Project:  "demo",
		Keyring:  "ring",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.ContainerType() != ContainerTypeKMS {
		t.Fatalf("unexpected container type: %s", c.ContainerType())
	}
}

func TestKMSContainerReadWriteNotImplemented(t *testing.T) {
	c, err := NewKMSContainer(KMSConfig{
		Endpoint: "https://kms.example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, err := c.Read(context.Background(), KeyQuery{KeyID: "k1"}); err == nil {
		t.Fatalf("expected not implemented error for read")
	}
	if err := c.Write(context.Background(), KeyWriteRequest{KeyID: "k1"}); err == nil {
		t.Fatalf("expected not implemented error for write")
	}
}
