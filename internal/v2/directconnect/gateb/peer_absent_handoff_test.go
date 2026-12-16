package gateb

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerAbsentControllerHandoff(t *testing.T) {
	proveControllerHandoff(t, privateProofStore(t))
}

func TestPeerAbsentLostAcknowledgement(t *testing.T) {
	f := newProof(t)
	b := f.books
	dir, trip := proofCrashScratch(t, b)
	store := enrollProofStore(t, privateProofStore(t), b)
	before := proofDiskDigest(t, b)
	c := startProofController(t, filepath.Dir(b.manager))
	id := c.identify(t, dir)
	f.view.Controller, f.view.Before.Controller = id, id
	in := proofControllerPlan{proofProcessInput: proofProcessPlan(t, f)}
	in.Operation = "disconnect"
	first := proofActivePrefix(t, f)[:1]
	c.serve(t, store, in, first, "DISCONNECTED")
	c.wait(t, 0)
	checkProofOwner(t, dir, trip)
	head, err := store.read()
	proofRequire(t, err)
	if head.Index != 1 || head.Previous != first[0] || proofDiskDigest(t, b) != before {
		t.Fatal("lost acknowledgement did not leave only the independent checkpoint")
	}
	replay := startProofController(t, filepath.Dir(b.manager))
	replay.identify(t, dir)
	in.Operation = "restored"
	replay.serve(t, store, in, nil, "DENIED")
	replay.wait(t, 0)
	checkProofOwner(t, dir, trip)
	if proofDiskDigest(t, b) != before {
		t.Fatal("replay after disconnect changed local history")
	}
}

// Compute the permitted prefix without probing or trusting a controller's
// proposed digests. The reference has separate, disposable local records.
func proofActivePrefix(t *testing.T, f *proofFixture) []string {
	t.Helper()
	ref := *f
	ref.books = newProofBooks(t, f.view.Trust)
	ref.ready(t)
	proofRequire(t, ref.session.record("probe", ref.view.Owner))
	h, err := ref.books.history()
	proofRequire(t, err)
	var hashes []string
	for _, item := range h.entries {
		hashes = append(hashes, item.Hash)
	}
	if len(hashes) != 7 || h.last.Step != "probe" {
		t.Fatal("unexpected reference prefix")
	}
	return hashes
}

func proveControllerHandoff(t *testing.T, file *os.File) {
	t.Helper()
	f := newProof(t)
	b := f.books
	root := filepath.Dir(b.manager)
	dir, trip := proofCrashScratch(t, b)
	store := enrollProofStore(t, file, b)
	first := startProofController(t, root)
	old := first.identify(t, dir)
	f.view.Controller, f.view.Before.Controller = old, old
	in := proofControllerPlan{proofProcessInput: proofProcessPlan(t, f)}
	in.Operation = "active"
	expected := proofActivePrefix(t, f)
	first.serve(t, store, in, expected, proofFrameMarker)
	h, err := b.history()
	proofRequire(t, err)
	if h.next != 7 || h.tip != expected[6] || h.last.Step != "probe" {
		t.Fatal("controller reached the frame without the expected prefix")
	}
	saved := proofDiskDigest(t, b)
	before := bytes.Clone(store.seen)

	// A second process must be refused before it can even receive a plan.
	// Observe the blocked writer's real lock and wait on its exact handle.
	busy := startProofController(t, root)
	if busy.line(t) != "HELD" {
		t.Fatal("second controller obtained a live owner's namespace")
	}
	busy.wait(t, 0)
	_, err = first.observedExit(f, h)
	proofReject(t, err, errProofEvidence)
	if proofDiskDigest(t, b) != saved || !bytes.Equal(store.seen, before) {
		t.Fatal("contender changed the active history")
	}
	_, err = io.WriteString(first.send, "X")
	proofRequire(t, err)
	first.wait(t, proofCrashExit)
	exit, err := first.observedExit(f, h)
	proofRequire(t, err)
	checkProofOwner(t, dir, trip)
	t.Log("C1C_HANDOFF active_frames=1 live_takeover=denied original_reaped=true")

	// All three local directories and the registry are simultaneously
	// restored to a consistent, empty enrollment. No trusted bytes are
	// copied into this snapshot. The original signed input is still valid.
	restored := newProofBooks(t, f.view.Trust)
	rollbackDir, rollbackTrip := proofCrashScratch(t, restored)
	empty := proofDiskDigest(t, restored)
	replay := startProofController(t, filepath.Dir(restored.manager))
	replay.identify(t, rollbackDir)
	in.Operation = "restored"
	replay.serve(t, store, in, nil, "DENIED")
	replay.wait(t, 0)
	checkProofOwner(t, rollbackDir, rollbackTrip)
	if proofDiskDigest(t, restored) != empty || !bytes.Equal(store.seen, before) {
		t.Fatal("replay changed the restored or trusted history")
	}

	// Only the manager witnesses the exact exit and signs a release.
	// Deliver neither the preparation nor the issuance to cleanup.
	x := in.Loss
	x.Gone = true
	recovery := proofControllerPlan{proofProcessInput: proofProcessInput{Operation: "recover", Initial: proofView{Trust: b.registry}}}
	// A valid cleanup signature and a supplied Gone bit are insufficient
	// without the supervisor's separate exit attestation for this tip.
	unverified := startProofController(t, root)
	x.Current = unverified.identify(t, dir)
	body, err := inspectLostProof(b, x, x.View.Clock)
	proofRequire(t, err)
	recovery.Loss, recovery.Receipt = x, f.sign(proofReleaseDomain, body)
	unverified.serve(t, store, recovery, nil, "UNVERIFIED")
	unverified.wait(t, 0)
	if proofDiskDigest(t, b) != saved || !bytes.Equal(store.seen, before) {
		t.Fatal("missing exit attestation changed history")
	}
	next := startProofController(t, root)
	current := next.identify(t, dir)
	// Supply the missing exit proof but replay the exact receipt and
	// claimed identity of the controller that just exited.
	recovery.Exit = exit
	next.serve(t, store, recovery, nil, "STALE")
	next.wait(t, 0)
	if proofDiskDigest(t, b) != saved || !bytes.Equal(store.seen, before) {
		t.Fatal("stale receipt changed evidence")
	}
	last := startProofController(t, root)
	x.Current = last.identify(t, dir)
	if x.Current == old || x.Current == current {
		t.Fatal("owner identity reused")
	}
	body, err = inspectLostProof(b, x, x.View.Clock)
	proofRequire(t, err)
	recovery.Receipt = f.sign(proofReleaseDomain, body)
	recovery.Loss = x
	recovery.Loss.Gone, recovery.Loss.Current = false, ""
	stop := proofEvent{body.History, body.Nonce, body.Attempt, "stopped", proofHash(proofJSON("controller_lost")), x.View.Clock}
	clean := proofEvent{proofHash(proofJSON(stop)), body.Nonce, body.Attempt, "cleaned", proofHash(proofJSON(recovery.Receipt)), x.View.Clock}
	tip := proofHash(proofJSON(clean))
	last.serve(t, store, recovery, []string{clean.Previous, tip}, "CLEANED")
	last.wait(t, 0)
	checkProofOwner(t, dir, trip)
	h, err = b.history()
	proofRequire(t, err)
	head, err := store.read()
	proofRequire(t, err)
	if h.next != 9 || h.entries[7].Event != stop || h.last != clean || h.tip != tip ||
		head != (proofCheckpoint{store.pin, 9, tip, ""}) {
		t.Fatal("controller loss did not lead to cleanup only")
	}
	t.Log("C1C_HANDOFF local_rollback=denied missing_exit=denied stale_release=denied recovery_frames=0 checkpoints=9 terminal=cleaned")
}
