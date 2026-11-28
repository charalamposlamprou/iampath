package snapshot

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/iampath/iampath/pkg/models"
)

func TestFileStoreSaveAndLoad(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	store := NewFileStore()

	orig := &models.EnvironmentSnapshot{
		SchemaVersion: models.SchemaVersion,
		CollectedAt:   time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC),
		Source:        models.SourceFixture,
		AWS: models.AWSSnapshot{
			AccountID: "123456789012",
			Partition: "aws",
		},
		Kubernetes: models.KubeSnapshot{
			ClusterName: "eks-prod",
		},
	}

	if err := store.Save(context.Background(), path, orig); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := store.Load(context.Background(), path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.AWS.AccountID != orig.AWS.AccountID || loaded.Kubernetes.ClusterName != orig.Kubernetes.ClusterName {
		t.Errorf("round-trip mismatch: got %+v", loaded)
	}
}

func TestFileStoreLoadValidationErrors(t *testing.T) {
	t.Parallel()
	store := NewFileStore()

	if _, err := store.Load(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := store.Load(context.Background(), filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Load(ctx, "ignored.json"); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}
