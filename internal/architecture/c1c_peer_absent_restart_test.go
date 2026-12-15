package architecture

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/token"
	"testing"
)

const (
	proofProcessFile  = "peer_absent_process_test.go"
	proofRecoveryFile = "peer_absent_recovery_test.go"
)

// Keep the subprocess capability narrow. Check the entire short launch
// sequence so that later edits cannot replace the path, argv, environment,
// or descriptors between validation and exec.
func checkProofProcess(positions *token.FileSet, file *ast.File, src []byte) error {
	source := func(n ast.Node) string {
		return string(src[positions.PositionFor(n.Pos(), false).Offset:positions.PositionFor(n.End(), false).Offset])
	}
	var launch *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == "runProofChild" {
			launch = f
		}
	}
	if launch == nil || launch.Body == nil {
		return fmt.Errorf("missing subprocess boundary")
	}
	want := []string{
		"exe, err := os.Executable()",
		`if err != nil {
		return proofChildResult{err: err}
	}`,
		`cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPeerAbsentProcessHelper$", "-test.count=1", "-test.timeout=20s")`,
		"cmd.Dir = root",
		`cmd.Env = []string{proofSubprocess + "=1", "GORACE=halt_on_error=1 atexit_sleep_ms=0", "GOCOVERDIR=coverage"}`,
		"cmd.Stdin = bytes.NewReader(proofJSON(in))",
		"var protocol bytes.Buffer",
		"cmd.Stderr = &protocol",
		"err = cmd.Run()",
		"return proofChildResult{protocol.String(), err}",
	}
	if len(launch.Body.List) != len(want) {
		return fmt.Errorf("unexpected subprocess setup")
	}
	for i, stmt := range launch.Body.List {
		if source(stmt) != want[i] {
			return fmt.Errorf("unexpected subprocess statement %d", i)
		}
	}
	var err error
	seen := map[string]int{}
	ast.Inspect(file, func(n ast.Node) bool {
		if err != nil || n == launch {
			return false
		}
		if s, ok := n.(*ast.SelectorExpr); ok {
			if ident, ok := ast.Unparen(s.X).(*ast.Ident); ok && ident.Name == "exec" && s.Sel.Name != "ExitError" {
				err = fmt.Errorf("extra subprocess capability")
			}
		}
		c, ok := n.(*ast.CaseClause)
		if !ok || len(c.List) != 1 {
			return true
		}
		mode := source(c.List[0])
		if mode != `"inspect"` && mode != `"release"` {
			return true
		}
		seen[mode]++
		ast.Inspect(c, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch source(call.Fun) {
			case "fmt.Fprintln", "fmt.Fprintf", "proofReject", "proofRequire":
			case "b.history":
				if mode != `"inspect"` {
					err = fmt.Errorf("unexpected history read")
				}
			case "confirmLostProof":
				if mode != `"release"` {
					err = fmt.Errorf("mutating inspection")
				}
			default:
				err = fmt.Errorf("unexpected recovery dispatch")
			}
			return true
		})
		if len(c.Body) == 0 {
			err = fmt.Errorf("empty restart case")
			return false
		}
		if _, ok := c.Body[len(c.Body)-1].(*ast.ReturnStmt); !ok {
			err = fmt.Errorf("recovery fell through to the active path")
		}
		return true
	})
	if err != nil {
		return err
	}
	if seen[`"inspect"`] != 1 || seen[`"release"`] != 1 {
		return fmt.Errorf("missing separate inspection or recovery case")
	}
	return nil
}

func testProofRestartBoundary(t *testing.T, process, recovery []byte) {
	t.Helper()
	for _, change := range [][3]string{
		{proofProcessFile, "ctx, exe,", "ctx, in.Step,"},
		{proofProcessFile, "-test.run=^TestPeerAbsentProcessHelper$", "-test.run=.*"},
		{proofProcessFile, "cmd.Dir = root", "cmd.Path = root"},
		{proofProcessFile, "cmd.Stderr = &protocol", "cmd.Stdout = &protocol"},
		{proofProcessFile, "cmd.Env = []string{", "cmd.Env = os.Environ()\n _ = []string{"},
		{proofProcessFile, "var exit *exec.ExitError", "exec.Command(in.Step)\n var exit *exec.ExitError"},
		{proofProcessFile, "h, err := b.history()", "h, err := beginProof()"},
		{proofProcessFile, "proofRequire(t, confirmLostProof", "s.probe()\n proofRequire(t, confirmLostProof"},
		{proofRecoveryFile, "import \"time\"", "import \"os/exec\""},
		{proofRecoveryFile, "b.registry.verify", "s.issue"},
		{proofRecoveryFile, "h, err := b.history()", "b.claim(e)\n h, err := b.history()"},
		{proofRecoveryFile, "b.claim(proofEvent", "s.probe(proofEvent"},
	} {
		raw := process
		if change[0] == proofRecoveryFile {
			raw = recovery
		}
		mutated := bytes.Replace(raw, []byte(change[1]), []byte(change[2]), 1)
		if bytes.Equal(raw, mutated) || checkPeerAbsentSource(change[0], mutated) == nil {
			t.Errorf("missed subprocess or recovery mutation %q", change[2])
		}
	}
}
