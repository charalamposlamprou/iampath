package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/iampath/iampath/pkg/models"
)

// Loader loads an EnvironmentSnapshot from a persisted source.
type Loader interface {
	Load(ctx context.Context, path string) (*models.EnvironmentSnapshot, error)
}

// Saver persists an EnvironmentSnapshot to disk.
type Saver interface {
	Save(ctx context.Context, path string, snap *models.EnvironmentSnapshot) error
}

// FileStore implements Loader and Saver for JSON snapshot files.
type FileStore struct{}

// NewFileStore returns a JSON file-backed snapshot store.
func NewFileStore() *FileStore {
	return &FileStore{}
}

// Load reads and validates an EnvironmentSnapshot JSON file.
func (s *FileStore) Load(ctx context.Context, path string) (*models.EnvironmentSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, errors.New("snapshot path must not be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read snapshot %q: %w", path, err)
	}
	var snap models.EnvironmentSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot %q: %w", path, err)
	}
	if err := Validate(&snap); err != nil {
		return nil, fmt.Errorf("invalid snapshot %q: %w", path, err)
	}
	return &snap, nil
}

// Save writes an EnvironmentSnapshot to disk as formatted JSON.
func (s *FileStore) Save(ctx context.Context, path string, snap *models.EnvironmentSnapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if snap == nil {
		return errors.New("snapshot must not be nil")
	}
	if err := Validate(snap); err != nil {
		return fmt.Errorf("validate snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write snapshot %q: %w", path, err)
	}
	return nil
}

// Validate checks basic structural integrity of an EnvironmentSnapshot.
func Validate(snap *models.EnvironmentSnapshot) error {
	if snap == nil {
		return errors.New("snapshot is nil")
	}
	if snap.SchemaVersion == "" {
		return errors.New("missing schemaVersion")
	}
	if snap.Kubernetes.ClusterName == "" && snap.AWS.AccountID == "" {
		return errors.New("snapshot must contain either kubernetes.clusterName or aws.accountId")
	}
	return nil
}
