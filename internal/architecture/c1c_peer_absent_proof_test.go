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

// Keep both presence exchanges small enough to audit.
// Review new calls individually, including package-local helpers. This
// source check complements the actual presence and residue tests in gateb.
func checkPeerAbsentSource(name string, src []byte) error {
	if !strings.HasSuffix(name, "_test.go") {
		return fmt.Errorf("not test-only")
	}
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, name, src, 0)
	if err != nil {
		return err
	}
	const carrier = "peer_absent_carrier_test.go"
	const ssh = "peer_absent_ssh_linux_test.go"
	if (name == ssh || name == "peer_absent_handoff_linux_test.go") && !strings.HasPrefix(string(src), "//go:build linux && natlab\n") {
		return fmt.Errorf("missing isolated Linux build constraint")
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || (imp.Name != nil && !(path == "runtime" && imp.Name.Name == "goruntime")) {
			return fmt.Errorf("unexpected import alias")
		}
		switch path {
		case "bufio", "os/exec":
			if name != proofControllerFile && (name != proofProcessFile || path != "os/exec") {
				return fmt.Errorf("unexpected subprocess dependency")
			}
		case "bytes", "context", "errors", "sync", "time", "winkyou/internal/governor":
		case "winkyou/internal/v2/directattempt", "winkyou/internal/v2/hardnatbudget",
			"winkyou/internal/v2/hardnatplan", "winkyou/internal/v2/oobcarrier":
			if name != carrier && name != ssh {
				return fmt.Errorf("carrier capability outside exchange")
			}
		case "net/netip", "strings", "winkyou/internal/v2/gatecrequest", "winkyou/internal/v2/sshassembly":
			if name != ssh {
				return fmt.Errorf("SSH capability outside isolated test")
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
	var function string
	ast.Inspect(file, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		if fn, ok := n.(*ast.FuncDecl); ok {
			function = fn.Name.Name
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Activate", "Commit", "Burn", "Dial", "ListenPacket", "NewUDPFactory", "RunForProduct", "ConsumeForCarrier", "StartProcess":
				err = fmt.Errorf("forbidden operation %s", sel.Sel.Name)
				return false
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || (name != carrier && name != ssh && name != proofRecoveryFile) {
			return true
		}
		if _, literal := call.Fun.(*ast.FuncLit); literal && name != proofRecoveryFile {
			return true
		}
		target := ast.Unparen(call.Fun)
		if typ, ok := target.(*ast.ArrayType); ok && name == ssh && typ.Len == nil {
			if id, ok := typ.Elt.(*ast.Ident); ok && id.Name == "byte" {
				return true
			}
		}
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
		if name == proofRecoveryFile {
			switch path {
			case "proofHash", "proofJSON", "b.history", "h.idle", "proofID", "proofClear", "v.Clock.validAfter",
				"signed.validAfter", "signed.UTC.Nanosecond", "v.Clock.ageSince", "len", "proofReadyIdentity", "proofStamp":
			case "inspectLostProof", "b.registry.verify", "b.claim":
				if function != "confirmLostProof" {
					err = fmt.Errorf("recovery write or confirmation outside release")
				}
			default:
				err = fmt.Errorf("unreviewed recovery call %q", path)
			}
			seen[path]++
			return true
		}
		switch path {
		case "s.mu.Lock", "s.mu.Unlock", "len", "context.WithTimeout", "cancel", "s.reserveProbe", "s.completeProbe",
			"hardnatbudget.For", "machine.AcquirePeer", "peer.AcquireAttempt", "peer.Close", "attempt.Close",
			"oobcarrier.AdoptHardNAT", "carrier.AwaitPresence", "carrier.Close", "carrier.Witness", "classifyProof", "errors.Join":
			seen[path]++
			return true
		}
		if name == ssh {
			switch path {
			case "netip.MustParseAddrPort":
				if len(call.Args) != 1 {
					err = fmt.Errorf("missing loopback endpoint")
					return false
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Value != `"127.0.0.1:40222"` {
					err = fmt.Errorf("unexpected SSH destination")
					return false
				}
			case "string", "t.Helper", "t.Skip", "t.Fatal", "t.TempDir", "t.Log", "os.Getenv", "os.Geteuid", "os.Readlink",
				"os.ReadFile", "os.Lstat", "os.IsNotExist", "strings.HasPrefix", "strings.Split", "strings.TrimSpace",
				"requirePrivateProof", "newProof", "f.ready", "newPrivateTestGovernor", "filepath.Join", "proofRequire",
				"writeProofSlot", "context.Background", "f.session.sshProbe", "proofReject", "bytes.Equal",
				"machine.Close", "governor.AcquirePreparedNamespace", "owner.Close", "f.session.finish", "f.after",
				"observePrivateSSH", "sshassembly.NewLoopbackAuthority", "sshassembly.BindClientConfig",
				"ctx.Deadline", "time.Until", "sshassembly.OpenClient", "stream.Close", "stream.Witness":
			default:
				err = fmt.Errorf("unreviewed isolated SSH call %q", path)
				return false
			}
			seen[path]++
			return true
		}
		switch path {
		case "p.mu.Lock", "p.mu.Unlock", "p.input.Read", "min", "proofWriteWitness",
			"s.active", "s.record", "s.stop", "s.remaining", "ctx.Err", "observeProof", "bytes.NewReader", "proofInitiatorFrame", "bytes.Equal",
			"machine.Snapshot", "r.classify", "errors.As", "errors.Is":
			seen[path]++
		default:
			err = fmt.Errorf("unreviewed exchange call %q", path)
		}
		return true
	})
	if err != nil {
		return err
	}
	if name == proofProcessFile {
		return checkProofProcess(positions, file, src)
	}
	if name == proofControllerFile {
		return checkProofController(positions, file, src)
	}
	if name == proofRecoveryFile && (seen["b.registry.verify"] != 1 || seen["b.claim"] != 2 || seen["inspectLostProof"] != 1) {
		return fmt.Errorf("lost recovery confirmation or stop sequence")
	}
	if name == ssh {
		for _, step := range []string{"netip.MustParseAddrPort", "requirePrivateProof", "sshassembly.NewLoopbackAuthority", "sshassembly.BindClientConfig",
			"sshassembly.OpenClient", "s.reserveProbe", "observePrivateSSH", "oobcarrier.AdoptHardNAT", "carrier.AwaitPresence",
			"carrier.Close", "classifyProof", "s.completeProbe"} {
			if seen[step] != 1 {
				return fmt.Errorf("expected one %s call site", step)
			}
		}
	}
	if name == carrier {
		for _, step := range []string{"observeProof", "proofWriteWitness", "machine.AcquirePeer", "peer.AcquireAttempt", "oobcarrier.AdoptHardNAT", "carrier.AwaitPresence", "carrier.Close", "carrier.Witness", "r.classify"} {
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
	var exchange, linux, process, recovery []byte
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
		if filepath.Base(path) == "peer_absent_ssh_linux_test.go" {
			linux = raw
		}
		switch filepath.Base(path) {
		case proofProcessFile:
			process = raw
		case proofRecoveryFile:
			recovery = raw
		}
	}
	testProofRestartBoundary(t, process, recovery)
	for _, change := range [][2]string{
		{"linux && natlab", "linux"}, {"127.0.0.1:40222", "127.0.0.1:40223"},
		{"sshassembly.OpenClient", "other.OpenClient"}, {"carrier.AwaitPresence", "carrier.Activate"},
		{"s.reserveProbe", "s.skipClaim"}, {"classifyProof", "accept"},
	} {
		mutated := bytes.Replace(linux, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(linux, mutated) || checkPeerAbsentSource("peer_absent_ssh_linux_test.go", mutated) == nil {
			t.Errorf("missed SSH mutation %s", change[1])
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
		{"proofWriteWitness()", "unobserved()"},
	} {
		mutated := bytes.Replace(exchange, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(mutated, exchange) || checkPeerAbsentSource(name, mutated) == nil {
			t.Errorf("boundary missed mutation %s", change[1])
		}
	}
}
