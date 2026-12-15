package gateb

import (
	"bytes"
	"sync"
	"time"
)

// The fixture supplies synthetic observations, never an executable command,
// a file chosen by a ticket, or any kind of general-purpose network handle.
type proofView struct {
	Clock                          proofClock
	Controller                     string
	Trust                          proofRegistry
	Before                         proofBefore
	Manifest                       []byte
	Inodes                         [3]uint64
	Outer, Host                    uint64
	LoopbackOnly                   bool
	Readings                       [2]proofReading
	Pairings, Controllers          int
	Owner                          proofOwner
	Ready, Isolated, StopAvailable bool
}

type proofSession struct {
	mu                        sync.Mutex
	books                     proofBooks
	trust                     proofRegistry
	nonce, attempt, tip, step string
	controller                string
	last, start               proofClock
	host, outer               uint64
	pairedAt, expiry          time.Time
	before                    proofBefore
	preparation               proofSeal
	candidate                 proofCandidate
	verified                  proofVerification
	envelope                  string
	owner                     proofOwner
	first                     error
}

func (s *proofSession) record(next string, in any) error {
	tip, err := s.books.claim(proofEvent{s.tip, s.nonce, s.attempt, next, proofHash(proofJSON(in)), s.last})
	if err != nil {
		if s.first == nil {
			s.first = err
		}
		return err
	}
	s.tip, s.step = tip, next
	return nil
}

func (s *proofSession) stop(cause error) error {
	if s.first == nil {
		s.first = cause
		if s.step != "closed" && s.step != "cleaned" {
			// Failure to persist the stop leaves the environment occupied.
			_ = s.record("stopped", cause.Error())
		}
	}
	return s.first
}

func (s *proofSession) remaining(now proofClock) time.Duration {
	limit := min(proofWindow, s.expiry.Sub(s.start.UTC))
	return min(limit-now.ageSince(s.start), s.expiry.Sub(now.UTC))
}

func (s *proofSession) sameResources(v proofView) bool {
	return v.Host == s.host && v.Outer == s.outer && v.Pairings == 1 && proofHash(v.Manifest) == s.candidate.ManifestHash &&
		v.Inodes == [3]uint64{s.candidate.Anchors[0].Inode, s.candidate.Anchors[1].Inode, s.candidate.Anchors[2].Inode}
}

func (s *proofSession) active(step string, v proofView, reserve time.Duration) error {
	if s.first != nil || s.step != step {
		return errProofOrder
	}
	if v.Trust != s.trust || v.Controller != s.controller || !v.Isolated || !v.StopAvailable || v.Controllers != 1 {
		return s.stop(errProofScope)
	}
	if !v.Clock.validAfter(s.last) {
		return s.stop(errProofWindow)
	}
	// Preserve the last observed time even when this check latches a stop.
	s.last = v.Clock
	if step != "prepared" {
		if s.remaining(v.Clock) <= reserve {
			return s.stop(errProofWindow)
		}
		if v.Before != s.before || !s.sameResources(v) {
			return s.stop(errProofBinding)
		}
	}
	return nil
}

func beginProof(b proofBooks, v proofView, draft []byte, nonce string, signed time.Time, a proofSeal) (*proofSession, error) {
	p, base := v.Trust.Policy, v.Before
	if v.Trust != b.registry || !proofID(nonce) || p.DraftHash != proofHash(draft) || !base.Clean || !base.Exclusive || !base.StopReady ||
		!base.Isolated || base.Classes != 10 || !proofDigest(base.Snapshot) || v.Controllers != 1 || !v.Isolated || !v.StopAvailable ||
		v.Pairings != 0 || v.Owner != (proofOwner{}) || v.Ready || !proofID(v.Controller) || base.Controller != v.Controller {
		return nil, errProofScope
	}
	if !proofClear(v.Readings) || v.Readings != base.Readings {
		return nil, errProofEvidence
	}
	if !v.Clock.validAfter(base.At) || base.At.UTC.IsZero() || base.At.Elapsed < 0 ||
		v.Clock.ageSince(base.At) > proofFresh || signed.Before(base.At.UTC) || signed.After(v.Clock.UTC) ||
		signed.Nanosecond() != 0 {
		return nil, errProofWindow
	}
	frozen := proofSeal{bytes.Clone(a.Message), bytes.Clone(a.Signature)}
	if err := b.registry.verify(proofPrepare, frozen, proofPrepareBody(p, nonce, base, signed)); err != nil {
		return nil, err
	}
	h, err := b.history()
	if err != nil || !h.idle() || h.nonces[nonce] {
		return nil, errProofHistory
	}
	s := &proofSession{books: b, trust: b.registry, controller: v.Controller, nonce: nonce, tip: h.tip, last: v.Clock, start: v.Clock, before: base, preparation: frozen}
	if err := s.record("prepared", frozen); err != nil {
		return nil, err
	}
	return s, nil
}

// Observe a synthetic pairing result. This package test cannot generate
// credentials or create anchors. A rejected observation ends the session.
func (s *proofSession) pair(v proofView) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.active("prepared", v, 0); err != nil {
		return err
	}
	if v.Before != s.before || v.Clock.ageSince(s.before.At) > proofFresh || !v.LoopbackOnly ||
		v.Pairings != 1 || v.Host == 0 || v.Outer == 0 || v.Host == v.Outer || v.Ready || v.Owner != (proofOwner{}) {
		return s.stop(errProofScope)
	}
	for _, n := range v.Inodes {
		if n == v.Host || n == v.Outer {
			return s.stop(errProofScope)
		}
	}
	c, err := proofDerive(proofHash(proofJSON(s.preparation)), v.Manifest, v.Inodes)
	if err != nil {
		return s.stop(err)
	}
	expiry, err := proofTime(c.Expires)
	if err != nil || !expiry.After(v.Clock.UTC) || expiry.After(v.Clock.UTC.Add(proofWindow)) {
		return s.stop(errProofWindow)
	}
	// Charge the synthetic pairing interval too. A changed wall clock must
	// never extend the monotonic limit captured at the preparation claim.
	s.pairedAt, s.expiry = v.Clock.UTC, expiry
	s.host, s.outer = v.Host, v.Outer
	s.candidate, s.attempt = c, c.Attempt
	return s.record("paired", c)
}

func (s *proofSession) verification(v proofView) proofVerification {
	return proofVerification{s.candidate.PrepareHash, proofHash(proofJSON(s.candidate)), s.tip, v.Readings, v.Pairings, v.Controllers}
}

func (s *proofSession) issue(v proofView, candidate []byte, signed time.Time, b proofSeal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.active("paired", v, 210*time.Second); err != nil {
		return err
	}
	if signed.Nanosecond() != 0 || signed.Before(s.pairedAt) || signed.After(v.Clock.UTC) {
		return s.stop(errProofWindow)
	}
	if !bytes.Equal(candidate, proofJSON(s.candidate)) {
		return s.stop(errProofBinding)
	}
	if !v.LoopbackOnly || v.Ready || v.Owner != (proofOwner{}) || v.Readings != s.before.Readings {
		return s.stop(errProofEvidence)
	}
	verified := s.verification(v)
	expected := proofIssueBody(s.trust.Policy, s.nonce, s.candidate, verified, signed)
	if err := s.trust.verify(proofIssue, b, expected); err != nil {
		return s.stop(err)
	}
	e := proofEnvelope(s.preparation, s.candidate, verified, b)
	if err := s.record("issued", e); err != nil {
		return err
	}
	s.envelope, s.verified = e, verified
	return nil
}

// The seal covers hashes of A/C/V. No signature includes its own hash.
func proofEnvelope(a proofSeal, candidate proofCandidate, verified proofVerification, b proofSeal) string {
	return proofHash(proofJSON(struct {
		A proofSeal
		C proofCandidate
		V proofVerification
		B proofSeal
	}{a, candidate, verified, b}))
}

func (s *proofSession) ready(v proofView, observed proofOwner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.active("issued", v, 0); err != nil {
		return err
	}
	for i, step := range []string{"ledger-i", "ledger-r"} {
		if v.Readings[i] != s.verified.Readings[i] {
			return s.stop(errProofEvidence)
		}
		if err := s.record(step, v.Readings[i]); err != nil {
			return err
		}
	}
	if !v.Ready || !v.LoopbackOnly || observed != v.Owner || observed.PID == 0 || observed.Start == 0 ||
		observed.Envelope != s.envelope || observed.Image != s.trust.Policy.Router ||
		observed.Net != v.Outer || observed.Net == 0 || observed.Net == v.Host {
		return s.stop(errProofScope)
	}
	s.owner = observed
	return s.record("ready", proofReadyIdentity(v))
}

type proofAfter struct {
	Owner                                     proofOwner
	Cancelled, Teardown, Empty, BaselineEqual bool
	Readings                                  [2]proofReading
}

// Only a matched negative may continue straight to readback. A stopped
// session needs a fresh, separately signed cleanup receipt, even after expiry.
func (s *proofSession) finish(after proofAfter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.step != "matched" || s.first != nil {
		return errProofOrder
	}
	if after.Owner != s.owner || !after.Cancelled || !after.Teardown || !after.Empty ||
		!after.BaselineEqual || after.Readings != s.verified.Readings {
		return s.stop(errProofEvidence)
	}
	return s.record("closed", after)
}

func (s *proofSession) cleanupBody(at proofClock, after proofAfter) proofCleanupBody {
	return proofCleanupBody{s.trust.Policy, s.nonce, s.attempt, proofHash([]byte(s.first.Error())), s.tip, proofStamp(at.UTC), proofHash(proofJSON(after)), s.owner, at.Elapsed}
}

func (s *proofSession) cleanup(v proofView, at proofClock, seal proofSeal, after proofAfter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.step != "stopped" || s.first == nil {
		return errProofOrder
	}
	if v.Trust != s.trust || !at.validAfter(s.last) || !v.Clock.validAfter(at) ||
		at.UTC.Nanosecond() != 0 || v.Clock.ageSince(at) > proofFresh {
		return errProofWindow
	}
	// Once issued, a missing or rejected owner is indeterminate. No later
	// empty snapshot can turn it into proof of a pre-launch stop.
	if !v.LoopbackOnly || !v.StopAvailable || v.Before != s.before ||
		(s.owner == (proofOwner{}) && (s.envelope != "" || v.Ready || after.Cancelled || after.Teardown)) {
		return errProofEvidence
	}
	if v.Controller != s.controller || v.Owner != s.owner || after.Owner != s.owner || !after.Empty || !after.BaselineEqual ||
		!v.Isolated || v.Controllers != 1 || s.attempt == "" || !s.sameResources(v) ||
		after.Readings != s.before.Readings || v.Readings != after.Readings ||
		(s.owner != (proofOwner{}) && (!after.Cancelled || !after.Teardown)) {
		return errProofEvidence
	}
	if err := s.trust.verify(proofCleanup, seal, s.cleanupBody(at, after)); err != nil {
		return err
	}
	s.last = v.Clock
	return s.record("cleaned", after)
}
