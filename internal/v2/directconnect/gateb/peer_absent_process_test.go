package gateb

import (
	"bytes"
	"context"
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

// The signer stays in the parent. The child has only a synthetic public
// registration, the exact draft, two signatures and fixture observations.
// Books and scratch space are fixed children of the private working directory.
type proofProcessInput struct {
	Initial                proofView
	Draft                  []byte
	Nonce, Attempt         string
	A, B                   proofSeal
	Operation, Step, Point string
	Loss                   proofLoss
	Receipt                proofSeal
	Contender              int
}

func proofProcessPlan(t *testing.T, f *proofFixture) proofProcessInput {
	t.Helper()
	// Derive the exact expected inputs without running the controller or
	// pre-populating its books. This fixture starts at the empty history.
	in := proofProcessInput{Initial: f.view, Draft: f.draft, Nonce: f.nonce, Attempt: f.attempt, A: f.sign(proofPrepare, f.a()), Operation: "run"}
	v := in.Initial
	v.Pairings = 1
	v.Manifest = proofJSON(proofManifest{f.attempt, proofStamp(v.Clock.UTC.Add(proofWindow))})
	prepared := proofHash(proofJSON(in.A))
	c, err := proofDerive(prepared, v.Manifest, v.Inodes)
	proofRequire(t, err)
	first := proofHash(proofJSON(proofEvent{"", f.nonce, "", "prepared", prepared, v.Clock}))
	ch := proofHash(proofJSON(c))
	second := proofHash(proofJSON(proofEvent{first, f.nonce, f.attempt, "paired", ch, v.Clock}))
	verified := proofVerification{prepared, ch, second, v.Readings, 1, 1}
	in.B = f.sign(proofIssue, proofIssueBody(v.Trust.Policy, f.nonce, c, verified, v.Clock.UTC))
	v.Owner = proofOwner{proofEnvelope(in.A, c, verified, in.B), v.Trust.Policy.Router, 32, 300, v.Outer}
	v.Ready = true
	v.Clock.UTC = v.Clock.UTC.Add(proofWindow + time.Second)
	v.Clock.Elapsed += proofWindow + time.Second
	in.Loss = proofLoss{Current: proofRandomID(t), View: v, After: proofAfter{v.Owner, true, true, true, true, v.Readings}}
	return in
}

const proofSubprocess = "WINKYOU_C1C_PROOF_SUBPROCESS"
const proofFrameMarker = "PROOF_MEMORY_FRAME"

// Only the isolated child sets this flag, before any memory writer exists.
// The parent counts actual Write calls even if the child never returns.
var proofFrameTrace, proofExitAtFrame bool
var proofHoldFrame bool

func proofWriteWitness() {
	if proofFrameTrace {
		fmt.Fprintln(os.Stderr, proofFrameMarker)
		if proofExitAtFrame {
			if proofHoldFrame {
				var ack [1]byte
				if _, err := io.ReadFull(os.Stdin, ack[:]); err != nil || ack[0] != 'X' {
					os.Exit(proofCrashExit + 1)
				}
			}
			os.Exit(proofCrashExit)
		}
	}
}

func TestPeerAbsentProcessHelper(t *testing.T) {
	if os.Getenv(proofSubprocess) != "1" {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	proofRequire(t, err)
	var in proofProcessInput
	if len(raw) > 65536 || json.Unmarshal(raw, &in) != nil || !bytes.Equal(raw, proofJSON(in)) {
		t.Fatal("invalid fixture message")
	}
	v := in.Initial
	registered, err := readProofSlot("registry.json")
	proofRequire(t, err)
	var registry proofRegistry
	if json.Unmarshal(registered, &registry) != nil || !bytes.Equal(registered, proofJSON(registry)) || registry != v.Trust {
		fmt.Fprintln(os.Stderr, "REGISTRY denied")
		return
	}
	b := proofBooks{manager: "manager", lab: "lab", witness: "witness", registry: registry, crashStep: in.Step, crashPoint: in.Point}
	proofFrameTrace = true
	proofExitAtFrame = in.Point == "write"
	switch in.Operation {
	case "inspect":
		h, err := b.history()
		if err != nil {
			proofReject(t, err, errProofHistory)
			fmt.Fprintln(os.Stderr, "STATE ambiguous")
		} else {
			fmt.Fprintf(os.Stderr, "STATE %d %s\n", h.next, h.last.Step)
		}
		return
	case "replay":
		_, err = beginProof(b, v, in.Draft, in.Nonce, v.Clock.UTC, in.A)
		proofReject(t, err, errProofHistory)
		fmt.Fprintln(os.Stderr, "REPLAY denied")
		return
	case "release":
		proofRequire(t, confirmLostProof(b, in.Loss, in.Loss.View.Clock, in.Receipt))
		fmt.Fprintln(os.Stderr, "RELEASE cleaned")
		return
	case "compete":
		if in.Contender < 1 || in.Contender > proofContenders {
			t.Fatal("missing contender identity")
		}
		b.contender = in.Contender
	case "run":
	default:
		t.Fatal("unknown child case")
	}
	s, err := beginProof(b, v, in.Draft, in.Nonce, v.Clock.UTC, in.A)
	if in.Operation == "compete" {
		if errors.Is(err, errProofHistory) {
			fmt.Fprintln(os.Stderr, "CLAIM denied")
			return
		}
		proofRequire(t, err)
		fmt.Fprintln(os.Stderr, "CLAIM won")
		return
	}
	proofRequire(t, err)
	v = readyProofChild(t, s, in)
	dir, err := filepath.Abs("governor")
	proofRequire(t, err)
	machine := openPrivateTestGovernor(t, dir, governor.ProfilePhase1ManualTraversal)
	obs, err := s.probe(context.Background(), v, machine, nil)
	proofRequire(t, err)
	if obs.Sent == 0 || obs.Received != 0 || obs.Class != "oob_stream_closed" || obs.Stage != "present" {
		t.Fatal("missing bounded memory observation")
	}
	proofRequire(t, s.finish(in.Loss.After))
	fmt.Fprintln(os.Stderr, "RESULT closed")
}

func readyProofChild(t *testing.T, s *proofSession, in proofProcessInput) proofView {
	t.Helper()
	v := in.Initial
	v.Pairings = 1
	v.Manifest = proofJSON(proofManifest{in.Attempt, proofStamp(v.Clock.UTC.Add(proofWindow))})
	proofRequire(t, s.pair(v))
	proofRequire(t, s.issue(v, proofJSON(s.candidate), v.Clock.UTC, in.B))
	v.Owner = in.Loss.View.Owner
	v.Ready = true
	proofRequire(t, s.ready(v, v.Owner))
	return v
}

type proofChildResult struct {
	output string
	err    error
}

// Spawn this test executable only. No incoming path, shell, signer,
// caller environment or field command is forwarded to the helper.
func runProofChild(ctx context.Context, root string, in proofProcessInput) proofChildResult {
	exe, err := os.Executable()
	if err != nil {
		return proofChildResult{err: err}
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPeerAbsentProcessHelper$", "-test.count=1", "-test.timeout=20s")
	cmd.Dir = root
	cmd.Env = []string{proofSubprocess + "=1", "GORACE=halt_on_error=1 atexit_sleep_ms=0", "GOCOVERDIR=coverage"}
	cmd.Stdin = bytes.NewReader(proofJSON(in))
	// Go writes PASS and coverage statistics to stdout. Only stderr
	// carries the exact helper protocol, including unexpected diagnostics.
	var protocol bytes.Buffer
	cmd.Stderr = &protocol
	err = cmd.Run()
	return proofChildResult{protocol.String(), err}
}

func requireProofChild(t *testing.T, b proofBooks, in proofProcessInput, crash bool, frames int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	r := runProofChild(ctx, filepath.Dir(b.manager), in)
	var exit *exec.ExitError
	if ctx.Err() != nil || (crash && (!errors.As(r.err, &exit) || exit.ExitCode() != proofCrashExit)) || (!crash && r.err != nil) {
		t.Fatalf("unexpected child exit for %s/%s/%s crash=%t error=%v", in.Operation, in.Step, in.Point, crash, r.err)
	}
	marker := []byte(proofFrameMarker + "\n")
	if bytes.Count([]byte(r.output), marker) != frames || (crash && !bytes.Equal([]byte(r.output), bytes.Repeat(marker, frames))) {
		t.Fatalf("unexpected number of memory writes, want %d", frames)
	}
	return r.output
}
