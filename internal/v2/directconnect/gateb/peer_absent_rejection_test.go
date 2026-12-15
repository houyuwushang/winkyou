package gateb

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"winkyou/internal/governor"
)

func TestPeerAbsentPreparation(t *testing.T) {
	f := newProof(t)
	at, a := f.view.Clock.UTC, f.a()
	good := f.sign(proofPrepare, a)
	other := newProof(t)
	for _, tc := range []struct {
		name string
		want error
	}{
		{"wrong_key", errProofSignature}, {"truncated", errProofSignature}, {"wrong_domain", errProofSignature},
		{"self_registered", errProofScope}, {"revoked", errProofScope}, {"offline", errProofScope},
		{"broader_purpose", errProofScope}, {"unregistered_boot", errProofScope}, {"stale", errProofWindow},
		{"future", errProofWindow}, {"dirty", errProofScope}, {"missing_class", errProofScope},
		{"no_stop", errProofScope}, {"second_controller", errProofScope}, {"draft_byte", errProofScope},
		{"new_baseline", errProofBinding}, {"duplicate", errProofBinding}, {"unknown", errProofBinding},
		{"wrong_case", errProofBinding}, {"trailing", errProofBinding}, {"different_nonce", errProofBinding},
		{"risk_drop", errProofBinding}, {"risk_fs", errProofBinding}, {"risk_parser", errProofBinding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, books, draft, ticket, signed := f.view, f.books, f.draft, good, at
			body := a
			switch tc.name {
			case "wrong_key":
				ticket = other.sign(proofPrepare, a)
			case "truncated":
				ticket.Signature = ticket.Signature[1:]
			case "wrong_domain":
				ticket = f.sign(proofIssue, a)
			case "self_registered":
				v.Trust = other.view.Trust
				ticket = other.sign(proofPrepare, proofPrepareBody(v.Trust.Policy, f.nonce, v.Before, at))
			case "revoked", "offline", "broader_purpose":
				v.Trust.Revoked = tc.name == "revoked"
				v.Trust.Online = tc.name != "offline"
				if tc.name == "broader_purpose" {
					v.Trust.Policy.Purpose = "all"
				}
				books.registry = v.Trust
				body.Policy = v.Trust.Policy
			case "unregistered_boot":
				v.Trust.Policy.Boot = proofRandomID(t)
			case "stale":
				v.Clock.Elapsed += proofFresh + 1
			case "future":
				signed = signed.Add(time.Second)
				body = proofPrepareBody(v.Trust.Policy, f.nonce, v.Before, signed)
			case "dirty":
				v.Before.Clean = false
			case "missing_class":
				v.Before.Classes--
			case "no_stop":
				v.StopAvailable = false
			case "second_controller":
				v.Controllers++
			case "draft_byte":
				draft = append(bytes.Clone(draft), '\n')
			case "new_baseline":
				v.Before.Snapshot = proofHash([]byte("other"))
			case "duplicate", "unknown", "wrong_case", "trailing":
				raw := bytes.Clone(ticket.Message)
				switch tc.name {
				case "duplicate":
					raw = append([]byte(`{"Nonce":"duplicate",`), raw[1:]...)
				case "unknown":
					raw = append([]byte(`{"extra":true,`), raw[1:]...)
				case "wrong_case":
					raw = bytes.Replace(raw, []byte("Policy"), []byte("policy"), 1)
				case "trailing":
					raw = append(raw, '\n')
				}
				ticket = proofSeal{raw, ed25519.Sign(f.key, proofInput(proofPrepare, raw))}
			case "different_nonce":
				body.Nonce = other.nonce
			case "risk_drop":
				body.AcceptDropPrivileges = false
			case "risk_fs":
				body.AcceptFilesystem = false
			case "risk_parser":
				body.AcceptParser = false
			}
			if body != a {
				ticket = f.sign(proofPrepare, body)
			}
			_, err := beginProof(books, v, draft, f.nonce, signed, ticket)
			proofReject(t, err, tc.want)
		})
	}
	h, err := f.books.history()
	proofRequire(t, err)
	if h.next != 0 {
		t.Fatal("invalid preparation consumed a slot")
	}
	f.advance(proofFresh)
	s, err := beginProof(f.books, f.view, f.draft, f.nonce, at, good)
	proofRequire(t, err)
	good.Message[0] ^= 1
	good.Signature[0] ^= 1
	proofRequire(t, f.books.registry.verify(proofPrepare, s.preparation, a))
}

func TestPeerAbsentDerivation(t *testing.T) {
	const id = "AAAAAAAAAAAAAAAAAAAAAA"
	m := proofManifest{id, "2030-01-02T03:14:05Z"}
	raw, inodes := proofJSON(m), [3]uint64{1, 2, 3}
	c, err := proofDerive("a", raw, inodes)
	proofRequire(t, err)
	for i, suffix := range []string{"-i", "-t", "-r"} {
		if c.Anchors[i] != (proofAnchor{"wyc1ce27dd9f5" + suffix, inodes[i]}) {
			t.Fatal("anchor derivation changed")
		}
	}
	for i, label := range []string{"credential", "initiator-request", "initiator-config", "responder-request", "responder-config", "host-pin", "ssh-identity"} {
		if c.References[i] != "fixture/"+id+"/"+label {
			t.Fatal("unexpected reference")
		}
	}
	for _, value := range []string{id[:21] + "B", id + "==", id[:10] + "\n" + id[10:], "", "../" + id} {
		_, err = proofDerive("a", proofJSON(proofManifest{value, m.Expires}), inodes)
		proofReject(t, err, errProofBinding)
	}
	for _, value := range []string{"2030-01-02T03:14:05.0Z", "2030-01-02T03:14:05+00:00", ""} {
		_, err = proofDerive("a", proofJSON(proofManifest{id, value}), inodes)
		proofReject(t, err, errProofWindow)
	}
	for _, value := range [][3]uint64{{1, 2, 1}, {0, 2, 3}} {
		_, err = proofDerive("a", raw, value)
		proofReject(t, err, errProofScope)
	}
}

func TestPeerAbsentIssue(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"attempt", errProofBinding}, {"inode", errProofBinding}, {"path", errProofBinding}, {"verification", errProofBinding},
		{"different_prepare", errProofBinding}, {"purpose", errProofBinding}, {"expiry", errProofBinding},
		{"second_pairing", errProofBinding}, {"changed_manifest", errProofBinding}, {"unisolated", errProofScope},
		{"revoked", errProofScope}, {"start_early", errProofEvidence}, {"pending", errProofEvidence}, {"claimed", errProofEvidence},
		{"used", errProofEvidence}, {"unknown", errProofEvidence}, {"trip", errProofEvidence}, {"blocked", errProofEvidence},
		{"future", errProofWindow}, {"backdated", errProofWindow}, {"clock_rollback", errProofWindow},
		{"elapsed", errProofWindow}, {"wall", errProofWindow}, {"short_manifest", errProofWindow}, {"room", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProof(t)
			f.prepare(t)
			s := f.session
			if tc.name == "short_manifest" {
				f.view.Manifest = proofJSON(proofManifest{f.attempt, proofStamp(f.view.Clock.UTC.Add(300 * time.Second))})
			}
			proofRequire(t, s.pair(f.view))
			v, c, b := f.view, s.candidate, f.b()
			at := v.Clock.UTC
			switch tc.name {
			case "attempt":
				b.Attempt = proofRandomID(t)
			case "inode":
				v.Inodes[1]++
			case "path":
				c.References[1] += "/../other"
			case "verification":
				b.VerificationHash = proofHash(nil)
			case "different_prepare":
				b.PrepareHash = proofHash(nil)
			case "purpose":
				b.Scope = "run_twice"
			case "expiry":
				b.NotAfter = proofStamp(at.Add(proofWindow + time.Second))
			case "second_pairing":
				v.Pairings++
			case "changed_manifest":
				v.Manifest = append(bytes.Clone(v.Manifest), ' ')
			case "unisolated":
				v.Isolated = false
			case "revoked":
				v.Trust.Revoked = true
			case "start_early":
				v.Ready = true
			case "pending":
				v.Readings[1].Pending = true
			case "claimed":
				v.Readings[0].Claimed = true
			case "used":
				v.Readings[1].Used = true
			case "unknown":
				v.Readings[0].Pairing = ""
			case "trip":
				v.Readings[1].Trip = "tripped"
			case "blocked":
				v.Readings[0].OrdinaryBlocked = true
			case "future":
				at = at.Add(time.Second)
			case "backdated":
				at = at.Add(-time.Second)
			case "clock_rollback":
				v.Clock.Elapsed--
			case "elapsed":
				v.Clock.Elapsed += 390 * time.Second
			case "wall":
				v.Clock.UTC = at.Add(390 * time.Second)
			case "short_manifest":
				v.Clock.Elapsed += 90 * time.Second
			case "room":
				v.Clock.Elapsed += 389 * time.Second
			}
			b.SignedAt, b.NotBefore = proofStamp(at), proofStamp(at)
			proofReject(t, s.issue(v, proofJSON(c), at, f.sign(proofIssue, b)), tc.want)
			proofReject(t, s.issue(f.view, proofJSON(s.candidate), f.view.Clock.UTC, f.sign(proofIssue, f.b())), errProofOrder)
			if tc.want != nil && (s.step != "stopped" || s.envelope != "") {
				t.Fatal("failed issuance created authority")
			}
		})
	}
}

func TestPeerAbsentLedger(t *testing.T) {
	f := newProof(t)
	for _, name := range []string{"swapped", "alias", "scope_missing", "journal_unknown", "journal_size", "trip_hash",
		"pending_unknown", "claimed_unknown", "campaign_missing", "campaign_blocked", "ordinary_blocked", "trip_blocked"} {
		t.Run(name, func(t *testing.T) {
			v := f.view
			r := &v.Readings[0]
			switch name {
			case "swapped":
				v.Readings[0], v.Readings[1] = v.Readings[1], v.Readings[0]
			case "alias":
				r.Scope = v.Readings[1].Scope
			case "scope_missing":
				r.Scope = ""
			case "journal_unknown":
				r.JournalHash = ""
			case "journal_size":
				r.JournalBytes = 0
			case "trip_hash":
				r.TripHash = "unknown"
			case "pending_unknown":
				r.PendingValid = false
			case "claimed_unknown":
				r.ClaimedValid = false
			case "campaign_missing":
				r.Campaign = ""
			case "campaign_blocked":
				r.CampaignBlocked = true
			case "ordinary_blocked":
				r.OrdinaryBlocked = true
			case "trip_blocked":
				r.TripBlocked = true
			}
			// Even a genuine signature over unsafe initial readings must fail.
			v.Before.Readings = v.Readings
			a := proofPrepareBody(v.Trust.Policy, f.nonce, v.Before, v.Clock.UTC)
			_, err := beginProof(f.books, v, f.draft, f.nonce, v.Clock.UTC, f.sign(proofPrepare, a))
			proofReject(t, err, errProofEvidence)
		})
	}
}

func TestPeerAbsentReady(t *testing.T) {
	for _, name := range []string{"ledger_i", "ledger_r", "pid", "start", "image", "envelope", "host", "missing", "extra_link", "changed_links", "changed_owner", "expired", "revoked", "baseline"} {
		t.Run(name, func(t *testing.T) {
			f := newProof(t)
			f.issue(t)
			s, v := f.session, f.view
			want := errProofScope
			switch name {
			case "baseline":
				v.Before.Snapshot = proofHash(nil)
				want = errProofBinding
			case "ledger_i":
				v.Readings[0].Trip = "unknown"
				want = errProofEvidence
			case "ledger_r":
				v.Readings[1].Slots = "claimed"
				want = errProofEvidence
			case "pid":
				v.Owner.PID = 0
			case "start":
				v.Owner.Start = 0
			case "image":
				v.Owner.Image = proofHash(nil)
			case "envelope":
				v.Owner.Envelope = proofHash(nil)
			case "host":
				v.Owner.Net = v.Host
			case "missing":
				v.Ready = false
			case "extra_link":
				v.LoopbackOnly = false
			case "changed_links", "changed_owner", "expired", "revoked":
				proofRequire(t, s.ready(v, v.Owner))
				switch name {
				case "changed_links":
					v.LoopbackOnly = false
					want = errProofEvidence
				case "changed_owner":
					v.Owner.Start++
					want = errProofEvidence
				case "expired":
					v.Clock.Elapsed += 540 * time.Second
					want = errProofWindow
				case "revoked":
					v.Trust.Revoked = true
				}
				machine, _ := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
				_, err := s.probe(context.Background(), v, machine, nil)
				proofReject(t, err, want)
				return
			}
			proofReject(t, s.ready(v, v.Owner), want)
			if s.owner != (proofOwner{}) || s.step != "stopped" {
				t.Fatal("accepted unverified owner")
			}
		})
	}
}
