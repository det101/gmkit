package container

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/det101/gmkit/container/internal/secretkv"
)

// ErrAliasNotFound is returned when no entry matches the requested alias.
var ErrAliasNotFound = errors.New("container: alias not found")

// LocalKVContainer is a single-file SM4-GCM encrypted key-value store.
//
// The underlying file is a self-describing JSON envelope (see secretkv).
// All entries live in memory after the first successful Load and are
// re-serialized on every mutation; reads are served from the in-memory cache.
type LocalKVContainer struct {
	config LocalKVConfig

	mu      sync.RWMutex
	entries map[string][]byte
	updated map[string]time.Time
	kdf     secretkv.KDFParams
	loaded  bool
}

// NewLocalKVContainer constructs a container, eagerly loading the underlying
// file if present. A non-existent file is treated as an empty store.
func NewLocalKVContainer(cfg LocalKVConfig) (*LocalKVContainer, error) {
	if strings.TrimSpace(cfg.Path) == "" {
		return nil, errors.New("local kv path is empty")
	}
	if strings.TrimSpace(cfg.Passphrase) == "" {
		return nil, errors.New("local kv passphrase is empty")
	}
	c := &LocalKVContainer{config: cfg}
	if err := c.reload(); err != nil {
		return nil, err
	}
	return c, nil
}

// ContainerType implements KeyContainer.
func (c *LocalKVContainer) ContainerType() ContainerType {
	return ContainerTypeLocalKV
}

// Read returns the entry whose alias equals query.Alias (case-insensitive).
func (c *LocalKVContainer) Read(ctx context.Context, query KeyQuery) (*KeyEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	alias := strings.TrimSpace(query.Alias)
	if alias == "" {
		return nil, errors.New("query alias is empty")
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	canonical, value, ok := c.lookupLocked(alias)
	if !ok {
		return nil, fmt.Errorf("%w: alias=%s", ErrAliasNotFound, alias)
	}

	keyID := strings.TrimSpace(query.KeyID)
	if keyID == "" {
		keyID = canonical
	}

	return &KeyEntry{
		KeyID:      keyID,
		Alias:      canonical,
		Algorithm:  strings.TrimSpace(query.Algorithm),
		KeyBase64:  base64.StdEncoding.EncodeToString(value),
		Exportable: true,
		Metadata: map[string]string{
			"containerType": string(ContainerTypeLocalKV),
			"updatedAt":     c.updated[canonical].Format(time.RFC3339Nano),
		},
	}, nil
}

// Write inserts or updates an entry. The whole store is re-encrypted and
// atomically rewritten to disk on success.
func (c *LocalKVContainer) Write(ctx context.Context, req KeyWriteRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	alias := strings.TrimSpace(req.Alias)
	if alias == "" {
		return errors.New("write alias is empty")
	}
	value, err := decodeWriteValue(req)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	canonical := c.canonicalAliasLocked(alias)
	if canonical == "" {
		canonical = alias
	}
	c.entries[canonical] = value
	c.updated[canonical] = time.Now()

	if err := c.persistLocked(); err != nil {
		return err
	}
	return nil
}

// Delete removes the entry whose alias matches (case-insensitive).
func (c *LocalKVContainer) Delete(ctx context.Context, alias string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return errors.New("delete alias is empty")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	canonical := c.canonicalAliasLocked(alias)
	if canonical == "" {
		return fmt.Errorf("%w: alias=%s", ErrAliasNotFound, alias)
	}
	delete(c.entries, canonical)
	delete(c.updated, canonical)
	return c.persistLocked()
}

// List returns all stored aliases sorted lexicographically.
func (c *LocalKVContainer) List(ctx context.Context) ([]KeyMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]KeyMeta, 0, len(c.entries))
	for alias := range c.entries {
		out = append(out, KeyMeta{
			Alias:     alias,
			UpdatedAt: c.updated[alias],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out, nil
}

// Refresh reloads the file from disk, replacing any in-memory state.
func (c *LocalKVContainer) Refresh(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.reload()
}

func (c *LocalKVContainer) reload() error {
	entries, kdf, err := secretkv.Load(c.config.Path, c.config.Passphrase)
	if err != nil {
		return fmt.Errorf("load kv: %w", err)
	}

	now := time.Now()
	updated := make(map[string]time.Time, len(entries))
	for alias := range entries {
		updated[alias] = now
	}

	c.mu.Lock()
	c.entries = entries
	c.updated = updated
	c.kdf = kdf
	c.loaded = true
	c.mu.Unlock()
	return nil
}

func (c *LocalKVContainer) persistLocked() error {
	if err := secretkv.Save(c.config.Path, c.config.Passphrase, c.entries, c.kdf); err != nil {
		return fmt.Errorf("save kv: %w", err)
	}
	return nil
}

func (c *LocalKVContainer) canonicalAliasLocked(alias string) string {
	if _, ok := c.entries[alias]; ok {
		return alias
	}
	target := strings.ToLower(alias)
	for k := range c.entries {
		if strings.ToLower(k) == target {
			return k
		}
	}
	return ""
}

func (c *LocalKVContainer) lookupLocked(alias string) (string, []byte, bool) {
	if v, ok := c.entries[alias]; ok {
		return alias, v, true
	}
	target := strings.ToLower(alias)
	for k, v := range c.entries {
		if strings.ToLower(k) == target {
			return k, v, true
		}
	}
	return "", nil, false
}

func decodeWriteValue(req KeyWriteRequest) ([]byte, error) {
	if strings.TrimSpace(req.KeyBase64) != "" {
		v, err := base64.StdEncoding.DecodeString(req.KeyBase64)
		if err != nil {
			return nil, fmt.Errorf("decode keyBase64: %w", err)
		}
		if len(v) == 0 {
			return nil, errors.New("decoded value is empty")
		}
		return v, nil
	}
	if strings.TrimSpace(req.KeyRef) != "" {
		return []byte(req.KeyRef), nil
	}
	return nil, errors.New("write request has no value")
}
