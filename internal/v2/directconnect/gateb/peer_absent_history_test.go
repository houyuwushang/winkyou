package gateb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
)

// A separate witness keeps a high-water mark outside both restorable books.
// Only the fixture creator enrolls it. Reopening must never initialize it.
type proofBooks struct {
	manager, lab, witness string
	// The manager pins this separately from the claimant's view.
	registry proofRegistry
}

func (b proofBooks) enrollment() []byte {
	return proofJSON(struct {
		Domain string
		Policy proofPolicy
	}{proofDomain + "/history", b.registry.Policy})
}

func (b proofBooks) checkpoint(n int, hash string) []byte {
	return proofJSON(struct {
		Enrollment string
		Index      int
		Tip        string
	}{proofHash(b.enrollment()), n, hash})
}

type proofEvent struct {
	Previous, Nonce, Attempt, Step, InputHash string
}

type proofEntry struct {
	Event proofEvent
	Hash  string
}

func proofSlot(root string, n int) string {
	return filepath.Join(root, fmt.Sprintf("%08d.json", n))
}

func readProofSlot(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 4096 ||
		(goruntime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		return nil, errProofHistory
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errProofHistory
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(current, info) {
		return nil, errProofHistory
	}
	buf, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || int64(len(buf)) != info.Size() {
		return nil, errProofHistory
	}
	return buf, nil
}

func writeProofSlot(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errProofHistory
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errProofHistory
	}
	if goruntime.GOOS != "windows" {
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return errProofHistory
		}
		defer dir.Close()
		if dir.Sync() != nil {
			return errProofHistory
		}
	}
	return nil
}

type proofHistory struct {
	tip              string
	last             proofEvent
	next             int
	nonces, attempts map[string]bool
}

func (h proofHistory) idle() bool {
	return h.next == 0 || h.last.Step == "closed" || h.last.Step == "cleaned"
}

// Claims are ordered across all sessions. Any mismatch is a read-only
// refusal, even if both books agree on an older, internally valid prefix.
func (b proofBooks) history() (proofHistory, error) {
	h := proofHistory{nonces: map[string]bool{}, attempts: map[string]bool{}}
	first, err := os.Lstat(b.manager)
	second, other := os.Lstat(b.lab)
	third, witnessErr := os.Lstat(b.witness)
	if err != nil || other != nil || witnessErr != nil || !first.IsDir() || !second.IsDir() || !third.IsDir() ||
		os.SameFile(first, second) || os.SameFile(first, third) || os.SameFile(second, third) {
		return h, errProofHistory
	}
	enrolled, err := readProofSlot(filepath.Join(b.witness, "enrollment.json"))
	if err != nil || !bytes.Equal(enrolled, b.enrollment()) {
		return h, errProofHistory
	}
	m, err := os.ReadDir(b.manager)
	l, other := os.ReadDir(b.lab)
	w, witnessErr := os.ReadDir(b.witness)
	if err != nil || other != nil || witnessErr != nil || len(m) != len(l) || len(w) != len(m)+1 || len(m) > 4096 {
		return h, errProofHistory
	}
	for i := range m {
		left, err := os.Lstat(proofSlot(b.manager, i))
		right, other := os.Lstat(proofSlot(b.lab, i))
		if err != nil || other != nil || os.SameFile(left, right) {
			return h, errProofHistory
		}
		a, err := readProofSlot(proofSlot(b.manager, i))
		z, other := readProofSlot(proofSlot(b.lab, i))
		var item proofEntry
		if err != nil || other != nil || !bytes.Equal(a, z) || json.Unmarshal(a, &item) != nil ||
			!bytes.Equal(a, proofJSON(item)) || item.Hash != proofHash(proofJSON(item.Event)) ||
			item.Event.Previous != h.tip || !h.allows(item.Event) {
			return h, errProofHistory
		}
		mark, err := readProofSlot(proofSlot(b.witness, i))
		if err != nil || !bytes.Equal(mark, b.checkpoint(i, item.Hash)) {
			return h, errProofHistory
		}
		h.nonces[item.Event.Nonce] = true
		if item.Event.Attempt != "" {
			h.attempts[item.Event.Attempt] = true
		}
		h.last, h.tip, h.next = item.Event, item.Hash, i+1
	}
	return h, nil
}

func (h proofHistory) allows(e proofEvent) bool {
	if h.next >= 4096 || !proofDigest(e.InputHash) || !proofID(e.Nonce) {
		return false
	}
	if h.idle() {
		// Do not start a session without space for the longest trace,
		// including a stop and a cleanup after a failed final readback.
		return h.next <= 4096-11 && e.Step == "prepared" && e.Attempt == "" && !h.nonces[e.Nonce]
	}
	if e.Nonce != h.last.Nonce {
		return false
	}
	if e.Step == "paired" {
		return h.last.Step == "prepared" && proofID(e.Attempt) && !h.attempts[e.Attempt]
	}
	if e.Attempt != h.last.Attempt {
		return false
	}
	if e.Step == "stopped" {
		return h.last.Step != "stopped"
	}
	next := map[string]string{
		"paired": "issued", "issued": "ledger-i", "ledger-i": "ledger-r", "ledger-r": "ready",
		"ready": "probe", "probe": "matched", "matched": "closed", "stopped": "cleaned",
	}
	return e.Step != "" && next[h.last.Step] == e.Step
}

func (b proofBooks) claim(event proofEvent) (string, error) {
	h, err := b.history()
	if err != nil || event.Previous != h.tip || !h.allows(event) {
		return "", errProofHistory
	}
	item := proofEntry{event, proofHash(proofJSON(event))}
	raw := proofJSON(item)
	// Competing processes must first win the same exclusive witness slot.
	// An interrupted write can permanently consume the opportunity.
	if err := writeProofSlot(proofSlot(b.witness, h.next), b.checkpoint(h.next, item.Hash)); err != nil {
		return "", err
	}
	for _, root := range []string{b.manager, b.lab} {
		if err := writeProofSlot(proofSlot(root, h.next), raw); err != nil {
			return "", err
		}
	}
	// Check the two independent copies before crossing the action boundary.
	after, err := b.history()
	if err != nil || after.tip != item.Hash {
		return "", errProofHistory
	}
	return item.Hash, nil
}
