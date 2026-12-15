package aceid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// MemoryStorage is a thread-safe in-memory Storage implementation.
type MemoryStorage struct {
	mu   sync.RWMutex
	data map[string]string
}

// NewMemoryStorage returns an empty MemoryStorage.
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{data: make(map[string]string)}
}

// Get returns the value for key.
func (m *MemoryStorage) Get(key string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[key]
	return v, ok, nil
}

// Set stores value under key.
func (m *MemoryStorage) Set(key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	return nil
}

// Remove deletes key if present.
func (m *MemoryStorage) Remove(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

// PrefixedStorage namespaces all keys in a wrapped Storage with "<prefix>:".
type PrefixedStorage struct {
	inner  Storage
	prefix string
}

// NewPrefixedStorage wraps inner with a fixed namespace prefix.
func NewPrefixedStorage(inner Storage, prefix string) *PrefixedStorage {
	return &PrefixedStorage{inner: inner, prefix: prefix + ":"}
}

func (p *PrefixedStorage) Get(key string) (string, bool, error) { return p.inner.Get(p.prefix + key) }
func (p *PrefixedStorage) Set(key, value string) error          { return p.inner.Set(p.prefix+key, value) }
func (p *PrefixedStorage) Remove(key string) error              { return p.inner.Remove(p.prefix + key) }

// FileStorage persists key-value entries to a JSON file with owner-only permissions (0600).
type FileStorage struct {
	mu   sync.Mutex
	path string
}

// NewFileStorage creates a FileStorage backed by path.
func NewFileStorage(path string) *FileStorage {
	return &FileStorage{path: path}
}

func (f *FileStorage) readAll() (map[string]string, error) {
	raw, err := os.ReadFile(f.path)
	if os.IsNotExist(err) {
		return make(map[string]string), nil
	}
	if err != nil {
		return nil, NewError(ErrCodeStorage, "Failed to read storage file", WithCause(err))
	}
	var out map[string]string
	if err := json.Unmarshal(raw, &out); err != nil {
		return make(map[string]string), nil
	}
	if out == nil {
		out = make(map[string]string)
	}
	return out, nil
}

func (f *FileStorage) writeAll(data map[string]string) error {
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return NewError(ErrCodeStorage, "Failed to create storage directory", WithCause(err))
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return NewError(ErrCodeStorage, "Failed to encode storage payload", WithCause(err))
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return NewError(ErrCodeStorage, "Failed to write temporary storage file", WithCause(err))
	}
	if err := os.Rename(tmp, f.path); err != nil {
		return NewError(ErrCodeStorage, "Failed to persist storage file", WithCause(err))
	}
	return nil
}

func (f *FileStorage) Get(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := f.readAll()
	if err != nil {
		return "", false, err
	}
	v, ok := data[key]
	return v, ok, nil
}

func (f *FileStorage) Set(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := f.readAll()
	if err != nil {
		return err
	}
	data[key] = value
	return f.writeAll(data)
}

func (f *FileStorage) Remove(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := f.readAll()
	if err != nil {
		return err
	}
	if _, ok := data[key]; !ok {
		return nil
	}
	delete(data, key)
	return f.writeAll(data)
}
