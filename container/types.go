package container

import "time"

// ContainerType identifies where keys are managed.
type ContainerType string

const (
	ContainerTypeLocalKV ContainerType = "local_kv"
	ContainerTypeKMS     ContainerType = "kms"
	ContainerTypeHSM     ContainerType = "hsm"
)

// KeyMeta is a lightweight key descriptor returned by KeyLister.
type KeyMeta struct {
	Alias     string
	Algorithm string
	UpdatedAt time.Time
}

// KeyEntry is a normalized key model returned by any container backend.
//
// - Exportable=true: KeyBase64 should be populated.
// - Exportable=false: KeyRef should be populated (typical KMS/HSM mode).
type KeyEntry struct {
	KeyID      string
	Alias      string
	Algorithm  string
	KeyBase64  string
	KeyRef     string
	Exportable bool
	Metadata   map[string]string
}

// KeyQuery is used to locate one key entry.
type KeyQuery struct {
	KeyID     string
	Alias     string
	Algorithm string
	Version   string
}

// KeyWriteRequest describes one key write operation.
type KeyWriteRequest struct {
	KeyID      string
	Alias      string
	Algorithm  string
	KeyBase64  string
	KeyRef     string
	Exportable bool
	Metadata   map[string]string
}
