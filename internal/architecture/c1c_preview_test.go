package architecture

import (
	"context"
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
	suite := filepath.Join(repositoryRoot(t), "internal", "architecture", "testdata", "c1c_preview_test.py")
	out, err := exec.CommandContext(ctx, python, "-I", "-B", suite, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("offline preview contract: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
