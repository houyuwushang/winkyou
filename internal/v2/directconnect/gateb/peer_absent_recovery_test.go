package gateb

import "time"

// The identity saved at readiness covers the entire synthetic resource set.
// An old process ID alone is never a recovery authority.
type proofIdentity struct {
	Controller       string
	Host, Outer      uint64
	Inodes           [3]uint64
	Manifest, Before string
	Owner            proofOwner
}

func proofReadyIdentity(v proofView) proofIdentity {
	return proofIdentity{v.Controller, v.Host, v.Outer, v.Inodes, proofHash(v.Manifest), proofHash(proofJSON(v.Before)), v.Owner}
}

// A restart has no proofSession, stream, governor, or method to send a frame.
// Wait for the actual original child outside this API before reporting Gone.
// Identity and readbacks are external fixture observations, never ticket input.
type proofLoss struct {
	Current string
	Gone    bool
	View    proofView
	After   proofAfter
}

type proofRelease struct {
	Policy                                                                           proofPolicy
	Nonce, Attempt, History, FirstStop, Previous, Current, Identity, After, SignedAt string
	Elapsed                                                                          time.Duration
}

const proofReleaseDomain = proofDomain + "/confirm-recovered-cleanup"

func inspectLostProof(b proofBooks, x proofLoss, signed proofClock) (proofRelease, error) {
	h, err := b.history()
	if err != nil {
		return proofRelease{}, errProofHistory
	}
	if h.idle() {
		return proofRelease{}, errProofOrder
	}
	v, a := x.View, x.After
	if !x.Gone || !proofID(x.Current) || x.Current == v.Controller || v.Controller != v.Before.Controller ||
		v.Trust != b.registry || !v.Trust.Online || v.Trust.Revoked || v.Controllers != 1 || !v.Isolated ||
		!v.StopAvailable || !v.LoopbackOnly || v.Pairings != 1 || !v.Ready || !proofClear(v.Readings) ||
		v.Before.Readings != v.Readings || v.Readings != a.Readings || a.Owner != v.Owner ||
		!a.Cancelled || !a.Teardown || !a.Empty || !a.BaselineEqual {
		return proofRelease{}, errProofEvidence
	}
	// Both clocks must cover the last durable observation, even if an
	// interrupted release already appended the first stop.
	if !signed.validAfter(v.Before.At) || !signed.validAfter(h.last.Clock) || !v.Clock.validAfter(signed) ||
		signed.UTC.Nanosecond() != 0 || v.Clock.ageSince(signed) > proofFresh {
		return proofRelease{}, errProofWindow
	}
	// Unknown ownership (including an interrupted setup) stays quarantined.
	// Restrict the search to this nonce. Never borrow a previous run's owner.
	var identity string
	for i := len(h.entries) - 1; i >= 0; i-- {
		e := h.entries[i].Event
		if e.Nonce != h.last.Nonce {
			break
		}
		if e.Step == "ready" {
			identity = e.InputHash
			break
		}
	}
	if identity == "" || identity != proofHash(proofJSON(proofReadyIdentity(v))) {
		return proofRelease{}, errProofBinding
	}
	stop := proofHash(proofJSON("controller_lost"))
	if h.last.Step == "stopped" {
		stop = h.last.InputHash
	}
	return proofRelease{b.registry.Policy, h.last.Nonce, h.last.Attempt, h.tip, stop, v.Controller, x.Current, identity, proofHash(proofJSON(a)), proofStamp(signed.UTC), signed.Elapsed}, nil
}

// Only an explicit signature over the freshly re-read state can record that
// external cleanup was verified. A race or a torn append keeps the original
// record. Neither function reopens an attempt or upgrades it to "closed".
func confirmLostProof(b proofBooks, x proofLoss, signed proofClock, seal proofSeal) error {
	body, err := inspectLostProof(b, x, signed)
	if err != nil {
		return err
	}
	if err = b.registry.verify(proofReleaseDomain, seal, body); err != nil {
		return err
	}
	h, err := b.history()
	if err != nil || h.tip != body.History {
		return errProofHistory
	}
	tip := h.tip
	if h.last.Step != "stopped" {
		tip, err = b.claim(proofEvent{tip, body.Nonce, body.Attempt, "stopped", body.FirstStop, x.View.Clock})
		if err != nil {
			return err
		}
	}
	_, err = b.claim(proofEvent{tip, body.Nonce, body.Attempt, "cleaned", proofHash(proofJSON(seal)), x.View.Clock})
	return err
}
