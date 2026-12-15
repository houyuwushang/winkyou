package gateb

import (
	"bytes"
	"testing"
	"time"
)

func lostAtFrame(t *testing.T) (*proofFixture, proofProcessInput) {
	t.Helper()
	f := newProof(t)
	in := proofProcessPlan(t, f)
	dir, trip := proofCrashScratch(t, f.books)
	in.Step, in.Point = "probe", "write"
	requireProofChild(t, f.books, in, true, 1)
	in.Loss.Gone = true
	proofCheckRestart(t, f.books, in, "probe", 7)
	checkProofOwner(t, dir, trip)
	in.Operation, in.Step, in.Point = "release", "", ""
	at := in.Loss.View.Clock
	body, err := inspectLostProof(f.books, in.Loss, at)
	proofRequire(t, err)
	in.Receipt = f.sign(proofReleaseDomain, body)
	return f, in
}

func TestPeerAbsentRecoveryScope(t *testing.T) {
	f, in := lostAtFrame(t)
	b := f.books
	at := in.Loss.View.Clock
	saved := proofDiskDigest(t, b)
	body, err := inspectLostProof(b, in.Loss, at)
	proofRequire(t, err)
	for _, name := range []string{"still_alive", "same_controller", "changed_controller", "new_boot", "reused_pid", "wrong_image", "changed_net", "inode", "manifest", "outer", "baseline", "owner", "guardian", "teardown", "residue", "drift", "trip", "journal", "offline", "revoked", "not_isolated", "stop_unavailable", "clock_back", "future", "stale", "wrong_key", "wrong_domain", "old_prepare", "old_issue", "changed_tip", "other_attempt", "other_first_stop", "changed_after", "trailing"} {
		t.Run(name, func(t *testing.T) {
			x, seal, when, reg := in.Loss, in.Receipt, at, b
			v := &x.View
			want := errProofEvidence
			switch name {
			case "still_alive":
				x.Gone = false
			case "same_controller":
				x.Current = v.Controller
			case "changed_controller":
				x.Current = proofRandomID(t)
				want = errProofBinding
			case "new_boot":
				v.Trust.Policy.Boot = proofRandomID(t)
			case "reused_pid":
				v.Owner.Start++
				x.After.Owner = v.Owner
				want = errProofBinding
			case "wrong_image":
				v.Owner.Image = proofHash(nil)
				x.After.Owner = v.Owner
				want = errProofBinding
			case "changed_net":
				v.Owner.Net++
				x.After.Owner = v.Owner
				want = errProofBinding
			case "inode":
				v.Inodes[0]++
				want = errProofBinding
			case "manifest":
				v.Manifest = []byte("{}")
				want = errProofBinding
			case "outer":
				v.Outer++
				want = errProofBinding
			case "baseline":
				v.Before.Snapshot = proofHash(nil)
				want = errProofBinding
			case "owner":
				x.After.Owner.PID++
			case "guardian":
				x.After.Cancelled = false
			case "teardown":
				x.After.Teardown = false
			case "residue":
				x.After.Empty = false
			case "drift":
				x.After.BaselineEqual = false
			case "trip":
				x.After.Readings[0].Trip = "tripped"
			case "journal":
				x.After.Readings[1].JournalBytes++
			case "offline":
				reg.registry.Online = false
				v.Trust = reg.registry
			case "revoked":
				reg.registry.Revoked = true
				v.Trust = reg.registry
			case "not_isolated":
				v.Isolated = false
			case "stop_unavailable":
				v.StopAvailable = false
			case "clock_back":
				v.Clock.Elapsed = -1
				want = errProofWindow
			case "future":
				when.UTC = at.UTC.Add(time.Second)
				want = errProofWindow
			case "stale":
				v.Clock.UTC = at.UTC.Add(proofFresh + time.Second)
				want = errProofWindow
			case "wrong_key":
				seal = newProof(t).sign(proofReleaseDomain, body)
				want = errProofSignature
			case "wrong_domain":
				seal = f.sign(proofCleanup, body)
				want = errProofSignature
			case "old_prepare":
				seal = in.A
				want = errProofSignature
			case "old_issue":
				seal = in.B
				want = errProofSignature
			default:
				m := body
				switch name {
				case "changed_tip":
					m.History = proofHash(nil)
				case "other_attempt":
					m.Attempt = proofRandomID(t)
				case "other_first_stop":
					m.FirstStop = proofHash(nil)
				case "changed_after":
					m.After = proofHash(nil)
				}
				seal = f.sign(proofReleaseDomain, m)
				want = errProofBinding
				if name == "trailing" {
					seal.Message = append(bytes.Clone(seal.Message), ' ')
					want = errProofSignature
				}
			}
			proofReject(t, confirmLostProof(reg, x, when, seal), want)
			if saved != proofDiskDigest(t, b) {
				t.Fatal("rejection consumed release or changed first stop")
			}
		})
	}
	if t.Failed() {
		return
	}
	// A receipt is neither a preparation ticket nor an issuance ticket.
	proofReject(t, b.registry.verify(proofPrepare, in.Receipt, body), errProofSignature)
	proofReject(t, b.registry.verify(proofIssue, in.Receipt, body), errProofSignature)
	if requireProofChild(t, b, in, false, 0) != "RELEASE cleaned\n" {
		t.Fatal("missing release")
	}
	proofCheckRestart(t, b, in, "cleaned", 9)
	h, err := b.history()
	proofRequire(t, err)
	if h.entries[7].Event.Step != "stopped" || h.entries[7].Event.InputHash != body.FirstStop || !h.idle() ||
		h.last.InputHash != proofHash(proofJSON(in.Receipt)) || !h.nonces[f.nonce] || !h.attempts[f.attempt] {
		t.Fatal("lost stop, release, or reservation")
	}
	proofReject(t, confirmLostProof(b, in.Loss, at, in.Receipt), errProofOrder)
	// A new authorized nonce cannot reuse the original attempt.
	f.nonce = proofRandomID(t)
	f.prepare(t)
	proofReject(t, f.session.pair(f.view), errProofHistory)
	_, err = inspectLostProof(b, in.Loss, at)
	proofReject(t, err, errProofBinding)
}

func TestPeerAbsentRecoveryClockFloor(t *testing.T) {
	f := newProof(t)
	f.issue(t)
	start := f.view.Clock
	f.advance(time.Minute)
	proofRequire(t, f.session.ready(f.view, f.view.Owner))
	x := proofLoss{Current: proofRandomID(t), Gone: true, View: f.view, After: f.after()}
	at := x.View.Clock
	body, err := inspectLostProof(f.books, x, at)
	proofRequire(t, err)
	seal := f.sign(proofReleaseDomain, body)
	saved := proofDiskDigest(t, f.books)
	for _, back := range []proofClock{start, {UTC: at.UTC, Elapsed: start.Elapsed}, {UTC: start.UTC, Elapsed: at.Elapsed}} {
		x.View.Clock = back
		_, err = inspectLostProof(f.books, x, back)
		proofReject(t, err, errProofWindow)
	}
	x.View.Clock = at
	x.View.Clock.Elapsed += proofFresh + time.Second
	proofReject(t, confirmLostProof(f.books, x, at, seal), errProofWindow)
	proofReject(t, confirmLostProof(f.books, x, x.View.Clock, seal), errProofBinding)
	if proofDiskDigest(t, f.books) != saved {
		t.Fatal("clock rejection changed history")
	}
}

func TestPeerAbsentRecoveryRetainsFailure(t *testing.T) {
	f := newProof(t)
	f.ready(t)
	proofReject(t, f.session.stop(errProofPresent), errProofPresent)
	original := proofHash(proofJSON(errProofPresent.Error()))
	x := proofLoss{Current: proofRandomID(t), Gone: true, View: f.view, After: f.after()}
	at := x.View.Clock
	body, err := inspectLostProof(f.books, x, at)
	proofRequire(t, err)
	if body.FirstStop != original {
		t.Fatal("lost earlier failure")
	}
	proofRequire(t, confirmLostProof(f.books, x, at, f.sign(proofReleaseDomain, body)))
	h, err := f.books.history()
	proofRequire(t, err)
	if h.next != 8 || h.last.Step != "cleaned" || h.entries[6].Event.InputHash != original {
		t.Fatal("cleanup overwrote earlier failure")
	}
}

func TestPeerAbsentInterruptedRelease(t *testing.T) {
	for index, step := range []string{"stopped", "cleaned"} {
		for _, point := range []string{"before", "witness", "manager", "lab", "verified"} {
			t.Run(step+"_"+point, func(t *testing.T) {
				f, in := lostAtFrame(t)
				b := f.books
				ref := proofReference(t, in)
				in.Step, in.Point = step, point
				requireProofChild(t, b, in, true, 0)
				proofCheckSlots(t, b, ref, 7+index, point)
				at := in.Loss.View.Clock
				if point == "witness" || point == "manager" {
					proofCheckRestart(t, b, in, "ambiguous", -1)
					proofReject(t, confirmLostProof(b, in.Loss, at, in.Receipt), errProofHistory)
					return
				}
				h, err := b.history()
				proofRequire(t, err)
				if step == "stopped" && point == "before" {
					proofCheckRestart(t, b, in, "probe", 7)
				} else if step == "cleaned" && point != "before" {
					proofCheckRestart(t, b, in, "cleaned", 9)
					proofReject(t, confirmLostProof(b, in.Loss, at, in.Receipt), errProofOrder)
					return
				} else {
					proofCheckRestart(t, b, in, "stopped", 8)
					proofReject(t, confirmLostProof(b, in.Loss, at, in.Receipt), errProofBinding)
				}
				// The second controller also died. New identity, new signature.
				in.Loss.Current = proofRandomID(t)
				proofReject(t, confirmLostProof(b, in.Loss, at, in.Receipt), errProofBinding)
				body, err := inspectLostProof(b, in.Loss, at)
				proofRequire(t, err)
				if h.last.Step == "stopped" && body.FirstStop != h.last.InputHash {
					t.Fatal("changed first stop")
				}
				in.Step, in.Point = "", ""
				in.Receipt = f.sign(proofReleaseDomain, body)
				requireProofChild(t, b, in, false, 0)
				proofCheckRestart(t, b, in, "cleaned", 9)
			})
		}
	}
}
