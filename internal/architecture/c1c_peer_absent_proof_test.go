package architecture

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Keep the only real exchange in the offline proof small enough to audit.
// Review new calls individually, including package-local helpers. This
// source check complements the actual presence and residue tests in gateb.
func checkPeerAbsentSource(name string, src []byte) error {
	if !strings.HasSuffix(name, "_test.go") {
		return fmt.Errorf("not test-only")
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		return err
	}
	const carrier = "peer_absent_carrier_test.go"
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || (imp.Name != nil && !(path == "runtime" && imp.Name.Name == "goruntime")) {
			return fmt.Errorf("unexpected import alias")
		}
		switch path {
		case "bytes", "context", "errors", "sync", "time", "winkyou/internal/governor":
		case "winkyou/internal/v2/directattempt", "winkyou/internal/v2/hardnatbudget",
			"winkyou/internal/v2/hardnatplan", "winkyou/internal/v2/oobcarrier":
			if name != carrier {
				return fmt.Errorf("carrier capability outside exchange")
			}
		case "crypto/ed25519", "crypto/rand", "crypto/sha256", "encoding/base64", "encoding/hex",
			"encoding/json", "fmt", "io", "os", "path/filepath", "runtime", "testing", "winkyou/internal/v2/rendezvouswire":
			if name == carrier {
				return fmt.Errorf("extra exchange dependency")
			}
		default:
			return fmt.Errorf("unexpected import %q", path)
		}
	}
	seen := map[string]int{}
	ast.Inspect(file, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Activate", "Commit", "Burn", "Dial", "ListenPacket", "NewUDPFactory", "RunForProduct", "ConsumeForCarrier", "StartProcess":
				err = fmt.Errorf("forbidden operation %s", sel.Sel.Name)
				return false
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || name != carrier {
			return true
		}
		if _, literal := call.Fun.(*ast.FuncLit); literal {
			return true
		}
		target := ast.Unparen(call.Fun)
		var path string
		for {
			sel, ok := target.(*ast.SelectorExpr)
			if !ok {
				break
			}
			path = "." + sel.Sel.Name + path
			target = ast.Unparen(sel.X)
		}
		ident, ok := target.(*ast.Ident)
		if !ok {
			err = fmt.Errorf("indirect exchange call")
			return false
		}
		path = ident.Name + path
		switch path {
		case "p.mu.Lock", "p.mu.Unlock", "p.input.Read", "s.mu.Lock", "s.mu.Unlock", "len", "min",
			"s.active", "s.record", "s.stop", "s.remaining", "context.WithTimeout", "ctx.Err", "cancel",
			"observeProof", "bytes.NewReader", "hardnatbudget.For", "machine.AcquirePeer", "machine.Snapshot",
			"peer.AcquireAttempt", "peer.Close", "attempt.Close", "oobcarrier.AdoptHardNAT",
			"carrier.AwaitPresence", "carrier.Close", "carrier.Witness", "r.classify", "errors.Join", "errors.As", "errors.Is":
			seen[path]++
		default:
			err = fmt.Errorf("unreviewed exchange call %q", path)
		}
		return true
	})
	if err != nil {
		return err
	}
	if name == carrier {
		for _, step := range []string{"observeProof", "machine.AcquirePeer", "peer.AcquireAttempt", "oobcarrier.AdoptHardNAT", "carrier.AwaitPresence", "carrier.Close", "carrier.Witness", "r.classify"} {
			if seen[step] != 1 {
				return fmt.Errorf("expected one %s call site", step)
			}
		}
	}
	return nil
}

func TestFieldC1cPeerAbsentProofBoundary(t *testing.T) {
	root := filepath.Join(repositoryRoot(t), "internal", "v2", "directconnect", "gateb")
	files, err := filepath.Glob(filepath.Join(root, "peer_absent_*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var exchange []byte
	const name = "peer_absent_carrier_test.go"
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = checkPeerAbsentSource(filepath.Base(path), raw); err != nil {
			t.Fatalf("%s: %v", filepath.Base(path), err)
		}
		if filepath.Base(path) == name {
			exchange = raw
		}
	}
	if len(exchange) == 0 {
		t.Fatal("missing memory exchange")
	}
	if checkPeerAbsentSource("peer_absent_carrier.go", exchange) == nil {
		t.Fatal("accepted production file")
	}
	for _, change := range [][2]string{
		{`"bytes"`, `"net"`}, {`"bytes"`, `bytes "os/exec"`},
		{"carrier.AwaitPresence(ctx)", "carrier.Activate(ctx)"},
		{"carrier.Witness()", "carrier.Commit()"},
		{"machine.Snapshot()", "machine.Unreviewed()"},
		{"r.classify(StagePresent, presence)", "run(ctx)"},
		{"carrier.Close()", "(carrier.Close())()"},
	} {
		mutated := bytes.Replace(exchange, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(mutated, exchange) || checkPeerAbsentSource(name, mutated) == nil {
			t.Errorf("boundary missed mutation %s", change[1])
		}
	}
}
