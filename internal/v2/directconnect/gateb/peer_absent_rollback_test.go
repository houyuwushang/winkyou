package gateb

import (
	"os"
	"path/filepath"
	"testing"
)

// The management checkpoint is retained outside both controller snapshots.
// Changing the fixture's paths models a restored volume without deleting any
// evidence or giving the replay a different nonce.
func TestPeerAbsentJointRollback(t *testing.T) {
	f := newProof(t)
	old := *f
	ticket := old.sign(proofPrepare, old.a())
	f.ready(t)
	for _, keep := range []int{0, 5} {
		name := "empty"
		if keep != 0 {
			name = "valid_prefix"
		}
		t.Run(name, func(t *testing.T) {
			b := old.books
			b.manager, b.lab = t.TempDir(), t.TempDir()
			for i := 0; i < keep; i++ {
				raw, err := readProofSlot(proofSlot(f.books.manager, i))
				proofRequire(t, err)
				for _, root := range []string{b.manager, b.lab} {
					proofRequire(t, writeProofSlot(proofSlot(root, i), raw))
				}
			}
			_, err := beginProof(b, old.view, old.draft, old.nonce, old.view.Clock.UTC, ticket)
			if err == nil {
				t.Fatal("restoring both books made the original preparation usable again")
			}
			proofReject(t, err, errProofHistory)
			_, err = b.history()
			proofReject(t, err, errProofHistory)
			for _, root := range []string{b.manager, b.lab} {
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != keep {
					t.Fatal("rollback refusal changed a book")
				}
			}
		})
	}
}

func TestPeerAbsentCheckpointFaults(t *testing.T) {
	f := newProof(t)
	f.prepare(t)
	slot, err := readProofSlot(proofSlot(f.books.witness, 0))
	proofRequire(t, err)
	for _, name := range []string{"unreachable", "unenrolled", "alias", "different_environment", "missing", "ahead", "partial", "other_tip", "same_length_rewrite"} {
		t.Run(name, func(t *testing.T) {
			b := f.books
			b.witness = t.TempDir()
			if name != "unenrolled" {
				proofRequire(t, writeProofSlot(filepath.Join(b.witness, "enrollment.json"), b.enrollment()))
			}
			if name != "missing" {
				raw := slot
				if name == "partial" {
					raw = raw[:1]
				}
				if name == "other_tip" {
					raw = b.checkpoint(0, proofHash(nil))
				}
				proofRequire(t, writeProofSlot(proofSlot(b.witness, 0), raw))
			}
			switch name {
			case "unreachable":
				b.witness = filepath.Join(b.witness, "absent")
			case "alias":
				b.witness = b.lab
			case "different_environment":
				b.registry.Policy.Environment = proofHash(nil)
			case "ahead":
				proofRequire(t, writeProofSlot(proofSlot(b.witness, 1), slot))
			case "same_length_rewrite":
				b.manager, b.lab = t.TempDir(), t.TempDir()
				event := proofEvent{"", proofRandomID(t), "", "prepared", proofHash(nil), f.view.Clock}
				record := proofJSON(proofEntry{event, proofHash(proofJSON(event))})
				for _, root := range []string{b.manager, b.lab} {
					proofRequire(t, writeProofSlot(proofSlot(root, 0), record))
				}
			}
			_, err := b.history()
			proofReject(t, err, errProofHistory)
		})
	}
}
