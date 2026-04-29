package container

import "context"

// KeyContainer abstracts key read/write for Local KV, KMS and HSM.
type KeyContainer interface {
	ContainerType() ContainerType
	Read(ctx context.Context, query KeyQuery) (*KeyEntry, error)
	Write(ctx context.Context, req KeyWriteRequest) error
}

// KeyLister is implemented by containers that can enumerate stored aliases.
type KeyLister interface {
	List(ctx context.Context) ([]KeyMeta, error)
}

// KeyDeleter is implemented by containers that support removing entries.
type KeyDeleter interface {
	Delete(ctx context.Context, alias string) error
}
