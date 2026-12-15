package gateb

import (
	"context"
	"errors"
	"testing"
	"time"

	"winkyou/internal/governor"
)

func proofConcurrent(t *testing.T, action func() error, refused error) {
	t.Helper()
	const workers = 16
	start, results := make(chan struct{}), make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			results <- action()
		}()
	}
	close(start)
	winners := 0
	for i := 0; i < workers; i++ {
		if err := <-results; err == nil {
			winners++
		} else if !errors.Is(err, refused) {
			t.Errorf("unexpected contention failure: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d successful claims, want exactly one", winners)
	}
}

func TestPeerAbsentConcurrentClaim(t *testing.T) {
	f := newProof(t)
	ticket := f.sign(proofPrepare, f.a())
	proofConcurrent(t, func() error {
		_, err := beginProof(f.books, f.view, f.draft, f.nonce, f.view.Clock.UTC, ticket)
		return err
	}, errProofHistory)
	h, err := f.books.history()
	proofRequire(t, err)
	if h.next != 1 || h.last.Step != "prepared" || h.idle() {
		t.Fatal("missing durable reservation")
	}
	// A different nonce cannot open the occupied environment either.
	f.nonce = proofRandomID(t)
	_, err = beginProof(f.books, f.view, f.draft, f.nonce, f.view.Clock.UTC, f.sign(proofPrepare, f.a()))
	proofReject(t, err, errProofHistory)
}

func TestPeerAbsentSingleUse(t *testing.T) {
	f := newProof(t)
	original := *f
	f.ready(t)
	s := f.session
	machine, _ := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
	f.advance(539 * time.Second)
	proofConcurrent(t, func() error {
		_, err := s.probe(context.Background(), f.view, machine, nil)
		return err
	}, errProofOrder)
	f.advance(proofWindow)
	proofRequire(t, s.finish(f.after()))
	proofReject(t, s.finish(f.after()), errProofOrder)
	h, err := original.books.history()
	proofRequire(t, err)
	if !h.idle() || h.next != 9 || !h.nonces[f.nonce] || !h.attempts[f.attempt] {
		t.Fatal("incomplete consumption trace")
	}
	// Reopen the two roots with no session memory. A new nonce cannot
	// resurrect the closed attempt, and the old nonce stays spent.
	_, err = beginProof(original.books, original.view, original.draft, original.nonce, original.view.Clock.UTC, original.sign(proofPrepare, original.a()))
	proofReject(t, err, errProofHistory)
	original.nonce = proofRandomID(t)
	original.prepare(t)
	proofReject(t, original.session.pair(original.view), errProofHistory)
	if original.session.first != errProofHistory {
		t.Fatal("ambiguous claim did not latch")
	}
}

func TestPeerAbsentHistoryFaults(t *testing.T) {
	f := newProof(t)
	baseline := *f
	f.pair(t)
	first, err := readProofSlot(proofSlot(f.books.manager, 0))
	proofRequire(t, err)
	second, err := readProofSlot(proofSlot(f.books.manager, 1))
	proofRequire(t, err)
	for _, name := range []string{"manager_only", "lab_only", "rollback", "partial", "mismatch", "gap", "swapped", "alias", "absent", "forged_transition"} {
		t.Run(name, func(t *testing.T) {
			b := newProofBooks(t, f.view.Trust)
			slot := func(root string, n int, raw []byte) {
				t.Helper()
				proofRequire(t, writeProofSlot(proofSlot(root, n), raw))
			}
			// Preserve a matching count for malformed book mutations. Otherwise
			// a missing witness alone would hide a broken history validator.
			if name != "manager_only" && name != "lab_only" && name != "alias" && name != "absent" && name != "forged_transition" {
				mark, err := readProofSlot(proofSlot(f.books.witness, 0))
				proofRequire(t, err)
				slot(b.witness, 0, mark)
			}
			if name == "swapped" {
				mark, err := readProofSlot(proofSlot(f.books.witness, 1))
				proofRequire(t, err)
				slot(b.witness, 1, mark)
			}
			switch name {
			case "manager_only":
				slot(b.manager, 0, first)
			case "lab_only":
				slot(b.lab, 0, first)
			case "rollback":
				b.manager = f.books.manager
				slot(b.lab, 0, first)
			case "partial":
				slot(b.manager, 0, first[:10])
				slot(b.lab, 0, first[:10])
			case "mismatch":
				slot(b.manager, 0, first)
				slot(b.lab, 0, second)
			case "gap":
				slot(b.manager, 1, second)
				slot(b.lab, 1, second)
			case "swapped":
				for _, root := range []string{b.manager, b.lab} {
					slot(root, 0, second)
					slot(root, 1, first)
				}
			case "alias":
				b.lab = b.manager
			case "absent":
				b.manager = proofSlot(b.manager, 1)
			case "forged_transition":
				e := proofEvent{"", f.nonce, f.attempt, "closed", proofHash(first), f.view.Clock}
				item := proofEntry{e, proofHash(proofJSON(e))}
				raw := proofJSON(item)
				slot(b.witness, 0, b.checkpoint(0, item.Hash))
				slot(b.manager, 0, raw)
				slot(b.lab, 0, raw)
			}
			_, err := b.history()
			proofReject(t, err, errProofHistory)
			g := baseline
			g.nonce = proofRandomID(t)
			_, err = beginProof(b, g.view, g.draft, g.nonce, g.view.Clock.UTC, g.sign(proofPrepare, g.a()))
			proofReject(t, err, errProofHistory)
		})
	}
}

func TestPeerAbsentClaimBeforeProbe(t *testing.T) {
	f := newProof(t)
	f.ready(t)
	s := f.session
	h, err := s.books.history()
	proofRequire(t, err)
	// A competing controller has reserved the action in one book. The
	// current controller must refuse before it tries the memory stream.
	proofRequire(t, writeProofSlot(proofSlot(s.books.manager, h.next), []byte("{")))
	machine, _ := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
	obs, err := s.probe(context.Background(), f.view, machine, proofPresence(t, f.attempt))
	proofReject(t, err, errProofHistory)
	if obs.Sent != 0 || obs.Received != 0 || s.first != errProofHistory {
		t.Fatal("crossed an ambiguous probe reservation")
	}
	_, err = s.probe(context.Background(), f.view, machine, nil)
	proofReject(t, err, errProofOrder)
}

func TestPeerAbsentCleanupGuards(t *testing.T) {
	for _, name := range []string{"unknown_owner", "before_stop", "stale_elapsed", "stale_utc"} {
		t.Run(name, func(t *testing.T) {
			f := newProof(t)
			f.issue(t)
			s := f.session
			want := errProofWindow
			if name == "unknown_owner" {
				f.view.Owner = proofOwner{}
				proofReject(t, s.ready(f.view, f.view.Owner), errProofScope)
				want = errProofEvidence
			} else {
				proofRequire(t, s.ready(f.view, f.view.Owner))
				old := f.view.Clock
				f.advance(proofWindow - 60*time.Second)
				_, err := s.probe(context.Background(), f.view, nil, nil)
				proofReject(t, err, errProofWindow)
				if name == "before_stop" {
					f.view.Clock = old
				}
			}
			tip := s.tip
			at, after := f.view.Clock, f.after()
			if name == "unknown_owner" {
				after.Cancelled, after.Teardown = false, false
				// A later empty view cannot erase the failed ownership check.
				f.view.Ready = false
			}
			seal := f.sign(proofCleanup, s.cleanupBody(at, after))
			switch name {
			case "stale_elapsed":
				f.view.Clock.Elapsed += proofFresh + time.Second
			case "stale_utc":
				f.view.Clock.UTC = f.view.Clock.UTC.Add(proofFresh + time.Second)
			}
			proofReject(t, s.cleanup(f.view, at, seal, after), want)
			h, err := s.books.history()
			proofRequire(t, err)
			if h.idle() || h.tip != tip || s.step != "stopped" {
				t.Fatal("unsafe cleanup released the reservation")
			}
		})
	}
}

func TestPeerAbsentStoppedCleanup(t *testing.T) {
	for _, name := range []string{"unexpected_peer", "changed_reading", "journal_digest", "journal_size", "trip_digest", "residue", "unknown_baseline"} {
		t.Run(name, func(t *testing.T) {
			f := newProof(t)
			f.ready(t)
			s := f.session
			machine, _ := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
			if name == "unexpected_peer" {
				_, err := s.probe(context.Background(), f.view, machine, proofPresence(t, f.attempt))
				proofReject(t, err, errProofPresent)
			} else {
				_, err := s.probe(context.Background(), f.view, machine, nil)
				proofRequire(t, err)
				bad := f.after()
				switch name {
				case "changed_reading":
					bad.Readings[1].Pending = true
				case "journal_digest":
					bad.Readings[0].JournalHash = proofHash(nil)
				case "journal_size":
					bad.Readings[1].JournalBytes++
				case "trip_digest":
					bad.Readings[0].TripHash = proofHash(nil)
				case "residue":
					bad.Empty = false
				case "unknown_baseline":
					bad.BaselineEqual = false
				}
				proofReject(t, s.finish(bad), errProofEvidence)
			}
			first, tip := s.first, s.tip
			proofReject(t, s.finish(f.after()), errProofOrder)
			f.advance(proofWindow + time.Second)
			at, after := f.view.Clock, f.after()
			body := s.cleanupBody(at, after)
			seal := f.sign(proofCleanup, body)
			changed := at
			changed.Elapsed--
			proofReject(t, s.cleanup(f.view, changed, seal, after), errProofBinding)
			proofReject(t, s.cleanup(f.view, at, f.sign(proofIssue, body), after), errProofSignature)
			other := body
			other.HistoryHash = proofHash(nil)
			proofReject(t, s.cleanup(f.view, at, f.sign(proofCleanup, other), after), errProofBinding)
			reused := f.view
			reused.Owner.Start++
			proofReject(t, s.cleanup(reused, at, seal, after), errProofEvidence)
			moved := f.view
			moved.Inodes[2]++
			proofReject(t, s.cleanup(moved, at, seal, after), errProofEvidence)
			dirty := after
			dirty.Readings[0].Trip = "unknown"
			proofReject(t, s.cleanup(f.view, at, seal, dirty), errProofEvidence)
			if s.step != "stopped" || s.tip != tip || s.first != first {
				t.Fatal("first failure changed")
			}
			proofRequire(t, s.cleanup(f.view, at, seal, after))
			proofReject(t, s.cleanup(f.view, at, seal, after), errProofOrder)
			_, err := s.probe(context.Background(), f.view, machine, nil)
			proofReject(t, err, errProofOrder)
			h, err := s.books.history()
			proofRequire(t, err)
			if !h.idle() || h.last.Step != "cleaned" || first == nil || s.first != first {
				t.Fatal("cleanup lost the original stop")
			}
		})
	}
}
