package gateb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"winkyou/internal/governor"
)

// A controller identity includes the per-acquisition random instance ID
// as well as the PID. Metadata alone never grants ownership.
func proofControllerID(info governor.OwnerInfo) string {
	sum := sha256.Sum256(proofJSON(info))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

const controllerEnv = "WINKYOU_C1C_PROOF_CONTROLLER"
const controllerExitDomain = proofDomain + "/observed-controller-exit"

type proofControllerPlan struct {
	proofProcessInput
	Exit proofSeal
}

type proofControllerExit struct {
	Controller, Tip string
}

func TestPeerAbsentControllerHelper(t *testing.T) {
	if os.Getenv(controllerEnv) != "1" {
		return
	}
	dir, err := filepath.Abs("governor")
	proofRequire(t, err)
	owner, err := governor.AcquirePreparedNamespace(dir, governor.ScopeMachine, "proof-controller")
	if errors.Is(err, governor.ErrOwnerHeld) {
		fmt.Fprintln(os.Stderr, "HELD")
		return
	}
	proofRequire(t, err)
	defer owner.Close()
	info := owner.Info()
	fmt.Fprintln(os.Stderr, string(proofJSON(info)))
	// Only one message. The parent cannot send a checkpoint response
	// until this child has decoded the plan and requested a comparison.
	var in proofControllerPlan
	raw, err := bufio.NewReaderSize(os.Stdin, 65537).ReadSlice('\n')
	proofRequire(t, err)
	if len(raw) > 65536 || json.Unmarshal(raw, &in) != nil || !bytes.Equal(raw, append(proofJSON(in), '\n')) {
		t.Fatal("invalid controller plan")
	}
	b := proofBooks{manager: "manager", lab: "lab", witness: "witness", registry: in.Initial.Trust, online: true}
	registry, err := readProofSlot("registry.json")
	proofRequire(t, err)
	if !bytes.Equal(registry, proofJSON(b.registry)) {
		t.Fatal("controller registry drift")
	}
	proofFrameTrace = true
	// The recovery path ignores the caller's Current and Gone fields.
	switch in.Operation {
	case "recover":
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
		return
	case "restored":
		_, err = beginProof(b, in.Initial, in.Draft, in.Nonce, in.Initial.Clock.UTC, in.A)
		proofReject(t, err, errProofHistory)
		fmt.Fprintln(os.Stderr, "DENIED")
		return
	case "active", "disconnect":
		if in.Initial.Controller != proofControllerID(info) {
			t.Fatal("wrong controller")
		}
	default:
		t.Fatal("unknown controller role")
	}
	if in.Operation == "disconnect" {
		_, err := beginProof(b, in.Initial, in.Draft, in.Nonce, in.Initial.Clock.UTC, in.A)
		proofReject(t, err, errProofHistory)
		fmt.Fprintln(os.Stderr, "DISCONNECTED")
		return
	}
	machine, err := governor.New(owner, governor.ProfilePhase1ManualTraversal, nil)
	proofRequire(t, err)
	defer machine.Close()
	s, err := beginProof(b, in.Initial, in.Draft, in.Nonce, in.Initial.Clock.UTC, in.A)
	proofRequire(t, err)
	v := readyProofChild(t, s, in.proofProcessInput)
	proofHoldFrame, proofExitAtFrame = true, true
	_, _ = s.probe(context.Background(), v, machine, nil)
	t.Fatal("original controller returned past the frame boundary")
}

type proofController struct {
	cmd    *exec.Cmd
	send   io.WriteCloser
	recv   *bufio.Scanner
	ctx    context.Context
	waited bool
	id     string
}

// The controller inherits neither the manager's checkpoint descriptor nor
// ambient credentials. There is no shell, selectable binary or field path.
func startProofController(t *testing.T, root string) *proofController {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	exe, err := os.Executable()
	proofRequire(t, err)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPeerAbsentControllerHelper$", "-test.count=1", "-test.timeout=20s")
	cmd.Dir = root
	cmd.Env = []string{controllerEnv + "=1", "GORACE=halt_on_error=1 atexit_sleep_ms=0", "GOCOVERDIR=coverage"}
	send, err := cmd.StdinPipe()
	proofRequire(t, err)
	recv, err := cmd.StderrPipe()
	proofRequire(t, err)
	proofRequire(t, cmd.Start())
	c := &proofController{cmd: cmd, send: send, recv: bufio.NewScanner(recv), ctx: ctx}
	t.Cleanup(func() {
		if !c.waited {
			_ = send.Close()
			cancel()
			_ = cmd.Wait()
		}
	})
	return c
}

func (c *proofController) line(t *testing.T) string {
	t.Helper()
	if !c.recv.Scan() {
		t.Fatal("controller protocol ended early")
	}
	return c.recv.Text()
}

func (c *proofController) wait(t *testing.T, code int) {
	t.Helper()
	if c.recv.Scan() || c.recv.Err() != nil {
		t.Fatal("extra controller output or read error")
	}
	err := c.cmd.Wait()
	c.waited = true
	var exit *exec.ExitError
	if c.ctx.Err() != nil || (code == 0 && err != nil) || (code != 0 && (!errors.As(err, &exit) || exit.ExitCode() != code)) {
		t.Fatal("unexpected controller exit")
	}
}

func (c *proofController) identify(t *testing.T, dir string) string {
	t.Helper()
	var reported governor.OwnerInfo
	raw := c.line(t)
	proofRequire(t, json.Unmarshal([]byte(raw), &reported))
	owner, err := governor.AcquirePreparedNamespace(dir, governor.ScopeMachine, "proof-observer")
	if owner != nil {
		_ = owner.Close()
	}
	var held *governor.OwnerHeldError
	if !errors.As(err, &held) || held.MetadataErr != nil || held.Owner != reported ||
		reported.PID != c.cmd.Process.Pid || reported.Scope != governor.ScopeMachine ||
		reported.BuildVersion != "proof-controller" || string(proofJSON(reported)) != raw {
		t.Fatal("controller and observed lock holder differ")
	}
	c.id = proofControllerID(reported)
	return c.id
}

func (c *proofController) observedExit(f *proofFixture, h proofHistory) (proofSeal, error) {
	state := c.cmd.ProcessState
	if !c.waited || state == nil || state.Pid() != c.cmd.Process.Pid || state.ExitCode() != proofCrashExit ||
		c.id == "" || c.id != f.view.Controller || h.last.Step != "probe" || h.last.Nonce != f.nonce || h.last.Attempt != f.attempt {
		return proofSeal{}, errProofEvidence
	}
	return f.sign(controllerExitDomain, proofControllerExit{c.id, h.tip}), nil
}

// An unexpected denial cannot count as proof of rejection. Require the
// exact stale request, and observe every expected write acknowledgement.
func (c *proofController) serve(t *testing.T, store *proofCheckpointStore, in proofControllerPlan, want []string, result string) {
	t.Helper()
	_, err := fmt.Fprintln(c.send, string(proofJSON(in)))
	proofRequire(t, err)
	denied, reads := 0, 0
	b := proofBooks{manager: filepath.Join(c.cmd.Dir, "manager"), lab: filepath.Join(c.cmd.Dir, "lab"),
		witness: filepath.Join(c.cmd.Dir, "witness"), registry: in.Initial.Trust}
	for range 40 {
		line := c.line(t)
		if line == result {
			if len(want) != 0 || reads == 0 || (result == "DENIED" && denied != 1) || (result != "DENIED" && denied != 0) {
				t.Fatal("incomplete controller checkpoint transcript")
			}
			return
		}
		var q proofCheckpoint
		if json.Unmarshal([]byte(line), &q) != nil || string(proofJSON(q)) != line {
			t.Fatal("unexpected controller response")
		}
		// The child is blocked on an acknowledgement. Observe the actual
		// local prefix before permitting any new record to reach disk.
		h, err := b.history()
		proofRequire(t, err)
		if h.next != q.Index || h.tip != q.Previous {
			t.Fatal("local history advanced before the checkpoint")
		}
		expected := ""
		if q.Next == "" {
			reads++
		} else if len(want) > 0 {
			expected, want = want[0], want[1:]
		}
		reply := "Y"
		if !store.accept(q, expected) {
			if result != "DENIED" || q != (proofCheckpoint{Enrollment: store.pin}) {
				t.Fatal("unexpected checkpoint rejection")
			}
			denied++
			reply = "N"
		}
		if result == "DISCONNECTED" && q.Next != "" {
			proofRequire(t, c.send.Close())
			if c.line(t) != "DISCONNECTED" || reads == 0 || len(want) != 0 {
				t.Fatal("controller continued after losing its checkpoint acknowledgement")
			}
			return
		}
		_, err = io.WriteString(c.send, reply)
		proofRequire(t, err)
	}
	t.Fatal("controller exceeded the request budget")
}
