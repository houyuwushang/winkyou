package gateb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The controller can compare or consume one exact step over the private
// pipe. There is no path, reset or enrollment operation on this channel.
type proofCheckpoint struct {
	Enrollment string
	Index      int
	Previous   string
	Next       string // empty for a read-only comparison
}

func (b proofBooks) compareTip(h proofHistory, next string) bool {
	q := proofCheckpoint{proofHash(b.enrollment()), h.next, h.tip, next}
	if _, err := fmt.Fprintln(os.Stderr, string(proofJSON(q))); err != nil {
		return false
	}
	var ack [1]byte
	_, err := io.ReadFull(os.Stdin, ack[:])
	return err == nil && ack[0] == 'Y'
}

// One manager owns an append descriptor across controller changes. On the
// isolated Linux runner the outer observer supplies it on stdin. It is
// never forwarded to a controller. Only this manager can enroll the pin.
type proofCheckpointStore struct {
	file   *os.File
	pin    string
	seen   []byte
	failed bool
}

func privateProofStore(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "checks"), os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0600)
	proofRequire(t, err)
	t.Cleanup(func() { proofRequire(t, f.Close()) })
	return f
}

func enrollProofStore(t *testing.T, file *os.File, b proofBooks) *proofCheckpointStore {
	t.Helper()
	info, err := file.Stat()
	proofRequire(t, err)
	if !info.Mode().IsRegular() || info.Size() != 0 {
		t.Fatal("expected an unused independent checkpoint")
	}
	s := &proofCheckpointStore{file: file, pin: proofHash(b.enrollment())}
	if !s.append([]byte(s.pin)) {
		t.Fatal("checkpoint enrollment failed")
	}
	if _, err := s.read(); err != nil {
		t.Fatal("missing initial checkpoint")
	}
	return s
}

// Pin the observed prefix in memory too. Losing a synced suffix while the
// manager is alive must never reopen that slot. An uncertain append consumes
// the opportunity even if only part of the record reached the file.
func (s *proofCheckpointStore) append(record []byte) bool {
	line := append(bytes.Clone(record), '\n')
	s.seen = append(s.seen, line...)
	n, err := s.file.Write(line)
	s.failed = err != nil || n != len(line) || s.file.Sync() != nil
	return !s.failed
}

func (s *proofCheckpointStore) read() (proofCheckpoint, error) {
	raw, err := io.ReadAll(io.NewSectionReader(s.file, 0, 4097))
	if s.failed || err != nil || len(raw) > 4096 || !bytes.Equal(raw, s.seen) || !bytes.HasSuffix(raw, []byte("\n")) {
		return proofCheckpoint{}, errProofHistory
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte("\n"))
	if string(lines[0]) != s.pin || len(lines) > 10 {
		return proofCheckpoint{}, errProofHistory
	}
	head := proofCheckpoint{Enrollment: s.pin}
	for _, line := range lines[1:] {
		var q proofCheckpoint
		if json.Unmarshal(line, &q) != nil || !bytes.Equal(line, proofJSON(q)) || !proofDigest(q.Next) {
			return proofCheckpoint{}, errProofHistory
		}
		next := q.Next
		q.Next = ""
		if q != head {
			return proofCheckpoint{}, errProofHistory
		}
		head.Index++
		head.Previous = next
	}
	return head, nil
}

// Check the supervisor's expected transition before granting the local
// witness write. The controller never supplies the expectation.
func (s *proofCheckpointStore) accept(q proofCheckpoint, expected string) bool {
	head, err := s.read()
	next := q.Next
	q.Next = ""
	if err != nil || head != q {
		return false
	}
	if next == "" {
		return true
	}
	if head.Index >= 9 || next != expected || !proofDigest(next) {
		return false
	}
	q.Next = next
	if !s.append(proofJSON(q)) {
		return false
	}
	after, err := s.read()
	return err == nil && after == (proofCheckpoint{s.pin, q.Index + 1, next, ""})
}

func TestPeerAbsentCheckpointCompareAndAppend(t *testing.T) {
	f := newProof(t)
	store := enrollProofStore(t, privateProofStore(t), f.books)
	first := proofHash([]byte("prepared"))
	second := proofHash([]byte("paired"))
	q := proofCheckpoint{store.pin, 0, "", first}
	if store.accept(q, second) || !store.accept(q, first) || store.accept(q, first) {
		t.Fatal("wrong step or duplicate append accepted")
	}
	for _, stale := range []proofCheckpoint{
		{store.pin, 0, "", ""}, {store.pin, 1, second, ""}, {second, 1, first, ""},
		{store.pin, 2, first, second}, {store.pin, 1, "", second},
	} {
		if store.accept(stale, second) {
			t.Fatal("accepted a stale or foreign checkpoint")
		}
	}
	q = proofCheckpoint{store.pin, 1, first, second}
	if !store.accept(q, second) {
		t.Fatal("refusal consumed the next slot")
	}
	// Simulate an external rollback. The manager's append handle itself
	// lacks truncation rights on Windows.
	proofRequire(t, os.Truncate(store.file.Name(), int64(len(store.pin)+1)))
	if store.accept(proofCheckpoint{Enrollment: store.pin}, "") {
		t.Fatal("truncating the independent file permitted a restart")
	}
}
