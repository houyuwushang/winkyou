//go:build linux && natlab

package gateb

import (
	"io"
	"os"
	"testing"
)

// The outer observer passes a single already-open append descriptor. A
// controller receives a fresh stdin pipe and cannot reopen the root file.
func TestPeerAbsentLinuxControllerHandoff(t *testing.T) {
	requirePrivateProof(t)
	info, err := os.Stdin.Stat()
	proofRequire(t, err)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 0 {
		t.Fatal("expected a new private checkpoint descriptor")
	}
	f, err := os.OpenFile("/proc/self/fd/0", os.O_WRONLY, 0)
	if f != nil {
		_ = f.Close()
	}
	if !os.IsPermission(err) {
		t.Fatal("unprivileged process could reopen the observer checkpoint")
	}
	proveControllerHandoff(t, os.Stdin)
	raw, err := io.ReadAll(io.NewSectionReader(os.Stdin, 0, 4097))
	proofRequire(t, err)
	t.Logf("C1C_HANDOFF_DIGEST %s", proofHash(raw))
}
