package architecture

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFieldC1cPeerAbsentPreview(t *testing.T) {
	python := "python3"
	if runtime.GOOS == "windows" {
		python = "python"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	root := repositoryRoot(t)
	suite := filepath.Join(root, "internal", "architecture", "testdata", "c1c_preview_test.py")
	// The Go test cache cannot observe a Python subprocess opening files.
	for _, path := range []string{
		suite,
		filepath.Join(root, "scripts", "c1c-peer-absent-preview.py"),
		filepath.Join(root, "internal", "v2", "fieldc1c", "testdata", "peer-absent.preview.json"),
	} {
		if _, err := os.ReadFile(path); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(ctx, python, "-I", "-B", suite, "-v")
	var details bytes.Buffer
	cmd.Stderr = &details
	out, err := cmd.Output()
	if err != nil || !bytes.Equal(bytes.TrimSpace(out), []byte("C1C_PREVIEW_TESTS_COMPLETED")) {
		t.Fatalf("incomplete offline preview contract: %v\n%s", err, details.String())
	}
	t.Log(details.String())
}
