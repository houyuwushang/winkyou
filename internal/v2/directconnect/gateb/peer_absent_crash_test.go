package gateb

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"winkyou/internal/governor"
)

func proofCrashScratch(t *testing.T, b proofBooks) (string, []byte) {
	t.Helper()
	dir := filepath.Join(filepath.Dir(b.manager), "governor")
	proofRequire(t, os.Mkdir(dir, 0700))
	preparePrivateTestGovernor(t, dir)
	tr, err := readProofSlot(filepath.Join(dir, "safety-trip.json"))
	proofRequire(t, err)
	return dir, tr
}

func checkProofOwner(t *testing.T, dir string, before []byte) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, "pairing-admission-v1.journal")); !os.IsNotExist(err) {
		t.Fatal("unknown or spent journal")
	}
	after, err := readProofSlot(filepath.Join(dir, "safety-trip.json"))
	proofRequire(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("trip changed")
	}
	owner, err := governor.AcquirePreparedNamespace(dir, governor.ScopeMachine, "proof-crash-readback")
	proofRequire(t, err)
	proofRequire(t, owner.Close())
}

// Hash every name and byte, including the separate management checkpoint.
// On ambiguity, a restart must not repair even a single missing file.
func proofDiskDigest(t *testing.T, b proofBooks) string {
	t.Helper()
	raw, err := readProofSlot(filepath.Join(filepath.Dir(b.manager), "registry.json"))
	proofRequire(t, err)
	data := []string{proofHash(raw)}
	for _, dir := range []string{b.witness, b.manager, b.lab} {
		data = append(data, "root")
		items, err := os.ReadDir(dir)
		proofRequire(t, err)
		for _, item := range items {
			raw, err := os.ReadFile(filepath.Join(dir, item.Name()))
			proofRequire(t, err)
			data = append(data, item.Name(), proofHash(raw))
		}
	}
	return proofHash(proofJSON(data))
}

func proofCheckRestart(t *testing.T, b proofBooks, in proofProcessInput, step string, n int) {
	t.Helper()
	saved := proofDiskDigest(t, b)
	in.Operation = "inspect"
	in.Step, in.Point = "", ""
	got := requireProofChild(t, b, in, false, 0)
	want := fmt.Sprintf("STATE %d %s\n", n, step)
	if n < 0 {
		want = "STATE ambiguous\n"
	}
	if got != want+"PASS\n" {
		t.Fatalf("restart did not report expected state %s", step)
	}
	if saved != proofDiskDigest(t, b) {
		t.Fatal("restart changed evidence")
	}
	if n != 0 {
		in.Operation = "replay"
		if requireProofChild(t, b, in, false, 0) != "REPLAY denied\nPASS\n" || saved != proofDiskDigest(t, b) {
			t.Fatal("replay accepted or changed evidence")
		}
	}
}

func TestPeerAbsentProcessRegistration(t *testing.T) {
	f := newProof(t)
	other := newProof(t)
	in := proofProcessPlan(t, other)
	in.Operation = "compete"
	saved := proofDiskDigest(t, f.books)
	if requireProofChild(t, f.books, in, false, 0) != "REGISTRY denied\nPASS\n" || saved != proofDiskDigest(t, f.books) {
		t.Fatal("child accepted a self-registered signer or modified history")
	}
}

func TestPeerAbsentProcessRollback(t *testing.T) {
	f := newProof(t)
	in := proofProcessPlan(t, f)
	dir, trip := proofCrashScratch(t, f.books)
	if requireProofChild(t, f.books, in, false, 1) != proofFrameMarker+"\nRESULT closed\nPASS\n" {
		t.Fatal("missing closed control")
	}
	checkProofOwner(t, dir, trip)
	proofCheckRestart(t, f.books, in, "closed", 9)
	// Recreate the empty original books but retain all nine checkpoints.
	restored := newProofBooks(t, f.view.Trust)
	for i := range 9 {
		raw, err := readProofSlot(proofSlot(f.books.witness, i))
		proofRequire(t, err)
		proofRequire(t, writeProofSlot(proofSlot(restored.witness, i), raw))
	}
	proofCheckRestart(t, restored, in, "ambiguous", -1)
}

func TestPeerAbsentCrashMatrix(t *testing.T) {
	steps := []string{"prepared", "paired", "issued", "ledger-i", "ledger-r", "ready", "probe", "matched", "closed"}
	for index, step := range steps {
		points := []string{"before", "witness", "manager", "lab", "verified"}
		if step == "probe" {
			points = append(points, "torn-witness", "torn-manager", "torn-lab", "write")
		}
		for _, point := range points {
			t.Run(step+"_"+point, func(t *testing.T) {
				f := newProof(t)
				b := f.books
				in := proofProcessPlan(t, f)
				in.Step, in.Point = step, point
				dir, trip := proofCrashScratch(t, b)
				frames := 0
				if index > 6 || point == "write" {
					frames = 1
				}
				requireProofChild(t, b, in, true, frames)
				in.Loss.Gone = true
				n, last := index+1, step
				switch point {
				case "before":
					n, last = index, ""
					if n != 0 {
						last = steps[n-1]
					}
				case "witness", "manager":
					n, last = -1, "ambiguous"
				case "torn-witness", "torn-manager", "torn-lab":
					root := map[string]string{"torn-witness": b.witness, "torn-manager": b.manager, "torn-lab": b.lab}[point]
					raw, err := os.ReadFile(proofSlot(root, index))
					proofRequire(t, err)
					if string(raw) != "{" {
						t.Fatal("missing partial write")
					}
					n, last = -1, "ambiguous"
				}
				proofCheckRestart(t, b, in, last, n)
				checkProofOwner(t, dir, trip)
				_, err := inspectLostProof(b, in.Loss, in.Loss.View.Clock.UTC)
				switch {
				case n < 0:
					proofReject(t, err, errProofHistory)
				case n == 0 || last == "closed":
					proofReject(t, err, errProofOrder)
				case n < 6:
					proofReject(t, err, errProofBinding)
				default:
					proofRequire(t, err)
				}
				t.Logf("CRASH step=%s point=%s state=%q frames=%d replay_frames=0 books_unchanged=true owner_reacquired=true", step, point, last, frames)
			})
		}
	}
}

func TestPeerAbsentProcessCompetition(t *testing.T) {
	f := newProof(t)
	in := proofProcessPlan(t, f)
	in.Operation = "compete"
	const workers = 4
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := make(chan struct{})
	results := make(chan proofChildResult, workers)
	for range workers {
		go func() {
			<-start
			results <- runProofChild(ctx, filepath.Dir(f.books.manager), in)
		}()
	}
	close(start)
	won, denied := 0, 0
	for range workers {
		r := <-results
		if r.err != nil {
			t.Errorf("claim child: %v", r.err)
			continue
		}
		switch r.output {
		case "CLAIM won\nPASS\n":
			won++
		case "CLAIM denied\nPASS\n":
			denied++
		default:
			t.Error("unexpected claim output")
		}
	}
	if won != 1 || denied != workers-1 {
		t.Fatalf("won=%d denied=%d", won, denied)
	}
	proofCheckRestart(t, f.books, in, "prepared", 1)
	t.Logf("PROCESS_CLAIM workers=%d won=%d denied=%d", workers, won, denied)
}
