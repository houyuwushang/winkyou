package architecture

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

const proofControllerFile = "peer_absent_controller_test.go"

// Only the controller helper can be launched. Pin everything up to Start,
// including the private pipes and replacement environment. No inherited
// checkpoint handle, shell, role parameter or alternate entrypoint.
func checkProofController(positions *token.FileSet, file *ast.File, src []byte) error {
	source := func(n ast.Node) string {
		return string(src[positions.PositionFor(n.Pos(), false).Offset:positions.PositionFor(n.End(), false).Offset])
	}
	want := []string{
		"t.Helper()",
		"ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)",
		"t.Cleanup(cancel)",
		"exe, err := os.Executable()",
		"proofRequire(t, err)",
		`cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPeerAbsentControllerHelper$", "-test.count=1", "-test.timeout=20s")`,
		"cmd.Dir = root",
		`cmd.Env = []string{controllerEnv + "=1", "GORACE=halt_on_error=1 atexit_sleep_ms=0", "GOCOVERDIR=coverage"}`,
		"send, err := cmd.StdinPipe()",
		"proofRequire(t, err)",
		"recv, err := cmd.StderrPipe()",
		"proofRequire(t, err)",
		"proofRequire(t, cmd.Start())",
	}
	var command ast.Stmt
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "startProofController" {
			continue
		}
		if fn.Body == nil || len(fn.Body.List) < len(want) {
			return fmt.Errorf("missing controller setup")
		}
		for i, line := range want {
			if source(fn.Body.List[i]) != line {
				return fmt.Errorf("controller setup changed at %d", i)
			}
		}
		command = fn.Body.List[5]
	}
	if command == nil {
		return fmt.Errorf("missing controller launch")
	}
	var err error
	var recovery, starts int
	ast.Inspect(file, func(n ast.Node) bool {
		if err != nil || n == command {
			return false
		}
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := ast.Unparen(node.X).(*ast.Ident); ok && id.Name == "exec" && node.Sel.Name != "Cmd" && node.Sel.Name != "ExitError" {
				err = fmt.Errorf("extra controller subprocess")
			}
			switch node.Sel.Name {
			case "Start":
				starts++
			case "Run", "Output", "CombinedOutput", "ExtraFiles", "SysProcAttr", "Environ":
				err = fmt.Errorf("unexpected controller capability")
			}
		case *ast.CaseClause:
			if len(node.List) != 1 || source(node.List[0]) != `"recover"` {
				return true
			}
			recovery++
			// Recovery must return without constructing an active session.
			// Do not accept a caller-supplied identity or death assertion.
			if source(node) != `case "recover":
		h, err := b.history()
		proofRequire(t, err)
		reaped := proofControllerExit{in.Loss.View.Controller, h.tip}
		err = b.registry.verify(controllerExitDomain, in.Exit, reaped)
		if err != nil {
			fmt.Fprintln(os.Stderr, "UNVERIFIED")
			return
		}
		in.Loss.Current = proofControllerID(info)
		in.Loss.Gone = true
		err = confirmLostProof(b, in.Loss, in.Loss.View.Clock, in.Receipt)
		if errors.Is(err, errProofBinding) {
			fmt.Fprintln(os.Stderr, "STALE")
			return
		}
		proofRequire(t, err)
		fmt.Fprintln(os.Stderr, "CLEANED")
		return` {
				err = fmt.Errorf("controller recovery path changed")
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	if recovery != 1 || starts != 1 {
		return fmt.Errorf("controller must have one launch and one recovery path")
	}
	return nil
}

func TestFieldC1cPeerAbsentControllerBoundary(t *testing.T) {
	root := filepath.Join(repositoryRoot(t), "internal", "v2", "directconnect", "gateb")
	raw, err := os.ReadFile(filepath.Join(root, proofControllerFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPeerAbsentSource(proofControllerFile, raw); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"ctx, exe,", "ctx, root,"},
		{"-test.run=^TestPeerAbsentControllerHelper$", "-test.run=.*"},
		{"cmd.Dir = root", "cmd.ExtraFiles = []*os.File{os.Stdin}"},
		{"cmd.Env = []string{", "cmd.Env = os.Environ()\n _ = []string{"},
		{"cmd.StderrPipe()", "cmd.StdoutPipe()"},
		{"c.waited = true", "exec.Command(root)\n c.waited = true"},
		{"b.registry.verify(controllerExitDomain", "b.registry.verify(proofReleaseDomain"},
		{"in.Loss.Current = proofControllerID(info)", "in.Loss.Current = in.Loss.Current"},
		{"err = confirmLostProof", "s.probe()\n err = confirmLostProof"},
	} {
		mutated := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, mutated) || checkPeerAbsentSource(proofControllerFile, mutated) == nil {
			t.Errorf("controller boundary missed %q", change[0])
		}
	}
}
