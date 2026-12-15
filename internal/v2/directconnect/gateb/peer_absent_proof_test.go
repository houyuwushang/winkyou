package gateb

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"winkyou/internal/governor"
	"winkyou/internal/v2/rendezvouswire"
)

type proofFixture struct {
	books          proofBooks
	key            ed25519.PrivateKey
	view           proofView
	draft          []byte
	nonce, attempt string
	session        *proofSession
}

func proofRequire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func proofReject(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func proofRandomID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	_, err := rand.Read(b[:])
	proofRequire(t, err)
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func newProofBooks(t *testing.T, registry proofRegistry) proofBooks {
	t.Helper()
	root := t.TempDir()
	b := proofBooks{manager: filepath.Join(root, "manager"), lab: filepath.Join(root, "lab"), witness: filepath.Join(root, "witness"), registry: registry}
	for _, dir := range []string{b.manager, b.lab, b.witness, filepath.Join(root, "coverage")} {
		proofRequire(t, os.Mkdir(dir, 0700))
	}
	proofRequire(t, writeProofSlot(filepath.Join(b.witness, "enrollment.json"), b.enrollment()))
	proofRequire(t, writeProofSlot(filepath.Join(root, "registry.json"), proofJSON(registry)))
	return b
}

func newProof(t *testing.T) *proofFixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	proofRequire(t, err)
	t.Cleanup(func() { clear(key) })
	draft, err := os.ReadFile(filepath.Join("..", "..", "fieldc1c", "testdata", "peer-absent.preview.json"))
	proofRequire(t, err)
	// Pin the reviewed fixture independently of the checkout line endings.
	// The signed digest below still covers the exact local bytes.
	if proofHash(bytes.ReplaceAll(draft, []byte("\r\n"), []byte("\n"))) != "6b8ceb4e2c074c3ef85748a9dcfe58e93bd9230f1f6f236520a9c7ec802ca56e" {
		t.Fatal("unexpected preview bytes")
	}
	var fixture struct {
		Bindings struct {
			Environment string `json:"environment_sha256"`
			Router      string `json:"router_binary_sha256"`
		} `json:"bindings"`
	}
	proofRequire(t, json.Unmarshal(draft, &fixture))
	p := proofPolicy{proofDomain, proofPurpose, "maintainer", fixture.Bindings.Environment, proofRandomID(t),
		proofHash(pub), proofHash(draft), fixture.Bindings.Router}
	clock := proofClock{UTC: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
	var readings [2]proofReading
	for i, role := range []string{"initiator", "responder"} {
		journal := []byte("synthetic journal " + role)
		readings[i] = proofReading{Role: role, Scope: proofHash([]byte("scope " + role)),
			Pairing: "ready", Campaign: "ready", Trip: "clear", Slots: "absent",
			PendingValid: true, ClaimedValid: true, JournalBytes: int64(len(journal)),
			JournalHash: proofHash(journal), TripHash: proofHash([]byte("clear trip " + role))}
	}
	controller := proofRandomID(t)
	v := proofView{Clock: clock, Controller: controller, Trust: proofRegistry{Policy: p, Public: [32]byte(pub), Online: true},
		Before: proofBefore{controller, clock, proofHash([]byte("synthetic-before")), 10, true, true, true, true, readings},
		Host:   1, Outer: 2, LoopbackOnly: true, Inodes: [3]uint64{3, 4, 5},
		Readings: readings, Controllers: 1, Isolated: true, StopAvailable: true}
	return &proofFixture{books: newProofBooks(t, v.Trust), key: key, view: v, draft: draft,
		nonce: proofRandomID(t), attempt: proofRandomID(t)}
}

func (f *proofFixture) sign(domain string, value any) proofSeal {
	raw := proofJSON(value)
	return proofSeal{raw, ed25519.Sign(f.key, proofInput(domain, raw))}
}

func (f *proofFixture) advance(d time.Duration) {
	f.view.Clock.UTC = f.view.Clock.UTC.Add(d)
	f.view.Clock.Elapsed += d
}

func (f *proofFixture) a() proofA {
	return proofPrepareBody(f.view.Trust.Policy, f.nonce, f.view.Before, f.view.Clock.UTC)
}

func (f *proofFixture) prepare(t *testing.T) {
	t.Helper()
	s, err := beginProof(f.books, f.view, f.draft, f.nonce, f.view.Clock.UTC, f.sign(proofPrepare, f.a()))
	proofRequire(t, err)
	f.session = s
	f.view.Pairings = 1
	f.view.Manifest = proofJSON(proofManifest{f.attempt, proofStamp(f.view.Clock.UTC.Add(proofWindow))})
}

func (f *proofFixture) pair(t *testing.T) {
	t.Helper()
	f.prepare(t)
	proofRequire(t, f.session.pair(f.view))
}

func (f *proofFixture) b() proofB {
	s := f.session
	return proofIssueBody(f.view.Trust.Policy, f.nonce, s.candidate, s.verification(f.view), f.view.Clock.UTC)
}

func (f *proofFixture) issue(t *testing.T) {
	t.Helper()
	f.pair(t)
	s := f.session
	proofRequire(t, s.issue(f.view, proofJSON(s.candidate), f.view.Clock.UTC, f.sign(proofIssue, f.b())))
	f.view.Ready = true
	f.view.Owner = proofOwner{s.envelope, s.trust.Policy.Router, 32, 300, f.view.Outer}
}

func (f *proofFixture) ready(t *testing.T) {
	t.Helper()
	f.issue(t)
	proofRequire(t, f.session.ready(f.view, f.view.Owner))
}

func (f *proofFixture) after() proofAfter {
	return proofAfter{f.view.Owner, true, true, true, true, f.view.Readings}
}

func proofEncodePresence(id string, slot rendezvouswire.Slot) ([]byte, error) {
	const profile = rendezvouswire.CallerProvidedStreamProfile
	payload, err := rendezvouswire.PresencePayloadForProfile(profile, id, slot)
	if err != nil {
		return nil, err
	}
	return rendezvouswire.EncodeForProfile(profile, rendezvouswire.KindPresence, payload)
}

func proofInitiatorFrame(id string) ([]byte, error) {
	return proofEncodePresence(id, rendezvouswire.SlotA)
}

func proofPresence(t *testing.T, id string) []byte {
	t.Helper()
	frame, err := proofEncodePresence(id, rendezvouswire.SlotB)
	proofRequire(t, err)
	return frame
}

func TestPeerAbsentWriteBinding(t *testing.T) {
	id := proofRandomID(t)
	want, err := proofInitiatorFrame(id)
	proofRequire(t, err)
	other, err := proofInitiatorFrame(proofRandomID(t))
	proofRequire(t, err)
	for _, raw := range [][]byte{nil, want[:len(want)-1], other, proofPresence(t, id)} {
		p := &proofStream{expected: want}
		n, err := p.Write(raw)
		proofReject(t, err, errProofEvidence)
		if n != 0 || p.out != 0 {
			t.Fatal("counted an invalid outbound frame")
		}
	}
	p := &proofStream{expected: want}
	_, err = p.Write(want)
	proofRequire(t, err)
	_, err = p.Write(want)
	proofReject(t, err, errProofEvidence)
}

func TestPeerAbsentCarrier(t *testing.T) {
	for _, name := range []string{"eof", "presence", "truncated_header", "truncated_payload", "other_channel", "bad_frame", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := newProof(t)
			f.ready(t)
			machine, namespace := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			frame := proofPresence(t, f.attempt)
			wire := frame
			want := errProofEvidence
			switch name {
			case "eof":
				wire = nil
				want = nil
			case "presence":
				want = errProofPresent
			case "truncated_header":
				wire = frame[:1]
			case "truncated_payload":
				wire = frame[:len(frame)-1]
			case "other_channel":
				wire = proofPresence(t, proofRandomID(t))
			case "bad_frame":
				wire[0] ^= 1
			case "cancelled":
				cancel()
			}
			trip := filepath.Join(namespace, "safety-trip.json")
			before, err := os.ReadFile(trip)
			proofRequire(t, err)
			s := f.session
			obs, err := s.probe(ctx, f.view, machine, wire)
			proofReject(t, err, want)
			if name != "cancelled" && (obs.Closes != 1 || !obs.Witness.Drained || !obs.Witness.Closed ||
				obs.Witness.FramesWritten != 1 || obs.Sent != len(frame)) {
				t.Fatalf("presence exchange did not drain: %+v", obs)
			}
			if name == "presence" && (obs.Witness.FramesRead != 1 || obs.Received != len(frame)) {
				t.Fatal("valid peer response never reached the guard")
			}
			if want == nil {
				if obs.Class != "oob_stream_closed" || obs.Stage != "present" || !obs.Witness.EOF || obs.Received != 0 ||
					s.step != "matched" {
					t.Fatalf("unexpected terminal: %+v", obs)
				}
				f.advance(proofWindow + time.Second)
				proofRequire(t, s.finish(f.after()))
				if s.step != "closed" {
					t.Fatal("not closed")
				}
				t.Log("memory carrier oob_stream_closed at present, one frame, EOF, closed and drained")
			} else if s.step != "stopped" || !errors.Is(s.first, want) {
				t.Fatal("unexpected input promoted to success")
			}
			_, err = s.probe(ctx, f.view, machine, nil)
			proofReject(t, err, errProofOrder)
			after, err := os.ReadFile(trip)
			proofRequire(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("safety trip changed")
			}
			if _, err := os.Lstat(filepath.Join(namespace, "pairing-admission-v1.journal")); !os.IsNotExist(err) {
				t.Fatal("unexpected pairing journal or unknown journal state")
			}
			snap := machine.Snapshot()
			if snap.ActiveAttempts != 0 || snap.ActivePeers != 0 || snap.HeavyweightAttempts != 0 ||
				snap.Reserved != (governor.Resources{}) || snap.SafetyTrip.BlocksActiveWork {
				t.Fatal("lease or safety residue")
			}
		})
	}
}
