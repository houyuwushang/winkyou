package natlab

import (
	"testing"

	"winkyou/internal/v2/gatecorchestrator"
	"winkyou/internal/v2/rendezvouswire"
	"winkyou/internal/v2/sshassembly"
)

// The refused SSH child can exit before the first write or between the
// write and the read deadline. Both return ErrCarrierTransport without a
// read observing EOF (job 152472934590). Require independent proof of a
// refusal in every case, plus a drained child and zero inbound bytes.
func fieldC1cRefusal(w gatecorchestrator.Witness, syn, rst uint64) bool {
	s, c := w.SSH, w.GateB.CarrierWitness
	if syn != 1 || rst != 1 || !s.Spawned || !s.Exited || !s.Drained || s.Killed ||
		s.StderrBytes <= 0 || s.StderrBytes > sshassembly.MaxStderrBytes || s.StdoutBytes != 0 ||
		!c.Closed || !c.DrainRegistered || !c.Drained || c.Deadline || c.FramesRead != 0 || c.BytesRead != 0 ||
		c.BytesWritten != s.StdinBytes {
		return false
	}
	// The initiator reads only after writing its entire presence frame.
	const size = rendezvouswire.HeaderBytes + 1 + len(rendezvouswire.CallerProvidedStreamProfile) + 16 + 1
	return (c.FramesWritten == 1 && c.BytesWritten == size) ||
		(!c.EOF && c.FramesWritten == 0 && c.BytesWritten == 0)
}

func TestFieldC1cRefusal(t *testing.T) {
	const profile = rendezvouswire.CallerProvidedStreamProfile
	payload, err := rendezvouswire.PresencePayloadForProfile(profile, "AAAAAAAAAAAAAAAAAAAAAA", rendezvouswire.SlotA)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := rendezvouswire.EncodeForProfile(profile, rendezvouswire.KindPresence, payload)
	if err != nil {
		t.Fatal(err)
	}
	var w gatecorchestrator.Witness
	w.SSH = sshassembly.Witness{Spawned: true, Exited: true, Drained: true, StderrBytes: 62}
	c := &w.GateB.CarrierWitness
	c.Closed, c.Drained, c.DrainRegistered = true, true, true
	if !fieldC1cRefusal(w, 1, 1) {
		t.Fatal("lost child exit before write")
	}
	c.EOF = true
	if fieldC1cRefusal(w, 1, 1) {
		t.Fatal("accepted EOF before initiator write")
	}
	c.FramesWritten, c.BytesWritten, w.SSH.StdinBytes = 1, len(frame), len(frame)
	for _, eof := range []bool{false, true} {
		c.EOF = eof
		if !fieldC1cRefusal(w, 1, 1) || fieldC1cRefusal(w, 1, 0) || fieldC1cRefusal(w, 2, 1) ||
			fieldC1cRefusal(w, 0, 1) || fieldC1cRefusal(w, 1, 2) {
			t.Fatalf("wrong refusal counts with EOF=%t", eof)
		}
		for name, mutate := range map[string]func(*gatecorchestrator.Witness){
			"reply":    func(v *gatecorchestrator.Witness) { v.SSH.StdoutBytes++ },
			"missing":  func(v *gatecorchestrator.Witness) { v.SSH.StderrBytes = 0 },
			"killed":   func(v *gatecorchestrator.Witness) { v.SSH.Killed = true },
			"live":     func(v *gatecorchestrator.Witness) { v.SSH.Exited = false },
			"pending":  func(v *gatecorchestrator.Witness) { v.SSH.Drained = false },
			"deadline": func(v *gatecorchestrator.Witness) { v.GateB.CarrierWitness.Deadline = true },
			"partial":  func(v *gatecorchestrator.Witness) { v.SSH.StdinBytes--; v.GateB.CarrierWitness.BytesWritten-- },
			"mismatch": func(v *gatecorchestrator.Witness) { v.SSH.StdinBytes-- },
			"extra":    func(v *gatecorchestrator.Witness) { v.GateB.CarrierWitness.FramesWritten++ },
			"carrier":  func(v *gatecorchestrator.Witness) { v.GateB.CarrierWitness.Drained = false },
		} {
			other := w
			mutate(&other)
			if fieldC1cRefusal(other, 1, 1) {
				t.Fatalf("accepted %s with EOF=%t", name, eof)
			}
		}
	}
}
