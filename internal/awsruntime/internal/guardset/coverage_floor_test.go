// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package guardset_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/awsruntime/internal/guardset"
)

// writeBindingsFile writes a synthetic bindings.go carrying the given
// import paths as blank imports plus the fixed header the parser needs.
func writeBindingsFile(t *testing.T, imports []string) string {
	t.Helper()
	var body strings.Builder
	body.WriteString("package bindings\nimport (\n")
	for _, imp := range imports {
		body.WriteString("\t_ \"" + imp + "\"\n")
	}
	body.WriteString(")\n")
	path := filepath.Join(t.TempDir(), "bindings.go")
	if err := os.WriteFile(path, []byte(body.String()), 0o600); err != nil {
		t.Fatalf("os.WriteFile(bindings) error = %v", err)
	}
	return path
}

// TestBindingsImportServicesReadsLiveShapedFile proves the source reader
// extracts exactly the runtimebind service set from a bindings-shaped
// file: blank runtimebind imports land, named and unrelated imports do
// not, and duplicates collapse.
func TestBindingsImportServicesReadsLiveShapedFile(t *testing.T) {
	t.Parallel()

	path := writeBindingsFile(t, []string{
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam/runtimebind",
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/catalog/app_registry/runtimebind",
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam/runtimebind",
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam",
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/awsruntime",
	})
	got, err := guardset.BindingsImportServices(path)
	if err != nil {
		t.Fatalf("BindingsImportServices() error = %v", err)
	}
	if len(got) != 2 || got[0] != "catalog/app_registry" || got[1] != "iam" {
		t.Fatalf("BindingsImportServices() = %v, want [catalog/app_registry iam]", got)
	}
}

// TestBindingsImportServicesSkipsNamedImports proves only blank imports
// register scanners: a named runtimebind import is inert, so the set stays
// empty instead of wiring a scanner the blank-import contract excludes.
func TestBindingsImportServicesSkipsNamedImports(t *testing.T) {
	t.Parallel()

	content := "package bindings\nimport (\n\tbind \"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam/runtimebind\"\n)\n"
	path := filepath.Join(t.TempDir(), "bindings.go")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("os.WriteFile(bindings) error = %v", err)
	}
	got, err := guardset.BindingsImportServices(path)
	if err != nil {
		t.Fatalf("BindingsImportServices() error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("BindingsImportServices() = %v, want empty (named imports register nothing)", got)
	}
}

// TestBindingsImportServicesRejectsUnparseableFile proves a syntactically
// broken bindings file fails closed instead of yielding a partial set.
func TestBindingsImportServicesRejectsUnparseableFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "bindings.go")
	if err := os.WriteFile(path, []byte("package bindings\nimport (\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(bindings) error = %v", err)
	}
	if _, err := guardset.BindingsImportServices(path); err == nil {
		t.Fatal("BindingsImportServices(broken) = nil, want parse error")
	}
}

// TestRuntimebindServiceDirsFindsSyntheticTree proves the directory walk
// reports exactly the services carrying a runtimebind package: plain
// files, bare service dirs, and a runtimebind-shaped file (not a dir)
// stay out, while top-level and one-deep nested runtimebind dirs land.
func TestRuntimebindServiceDirsFindsSyntheticTree(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mkdirs := []string{
		"iam/runtimebind",
		"grouped/nested/runtimebind",
		"bare",
	}
	for _, dir := range mkdirs {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatalf("os.MkdirAll(%s) error = %v", dir, err)
		}
	}
	// A runtimebind-shaped regular file is not a runtimebind package.
	if err := os.MkdirAll(filepath.Join(root, "filey"), 0o755); err != nil {
		t.Fatalf("os.MkdirAll(filey) error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "filey", "runtimebind"), []byte("x"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(runtimebind file) error = %v", err)
	}
	// A top-level file is not a service.
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte("x"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(README) error = %v", err)
	}

	got, err := guardset.RuntimebindServiceDirs(root)
	if err != nil {
		t.Fatalf("RuntimebindServiceDirs() error = %v", err)
	}
	if len(got) != 2 || got[0] != "grouped/nested" || got[1] != "iam" {
		t.Fatalf("RuntimebindServiceDirs() = %v, want [grouped/nested iam]", got)
	}
}

// TestRuntimebindServiceDirsRejectsMissingRoot proves a missing services
// root fails closed instead of reporting an empty (matching) set.
func TestRuntimebindServiceDirsRejectsMissingRoot(t *testing.T) {
	t.Parallel()

	if _, err := guardset.RuntimebindServiceDirs(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("RuntimebindServiceDirs(missing) = nil, want error")
	}
}

// TestServiceFromImportPathRejectsEmptyTokens proves malformed runtimebind
// tails (empty service or group segments) are ignored rather than
// reported as blank service tokens.
func TestServiceFromImportPathRejectsEmptyTokens(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service//runtimebind",
		"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/a//runtimebind",
	} {
		if got, ok := guardset.ServiceFromImportPath(path); ok || got != "" {
			t.Errorf("ServiceFromImportPath(%q) = (%q, %v), want (\"\", false)", path, got, ok)
		}
	}
}
