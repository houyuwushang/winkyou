package gateb

// This test protocol has no signer in a product build. Neither its synthetic
// inputs nor a successful decision can construct a field instance.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	proofDomain  = "winkyou-c1c-peer-absent-proof/1"
	proofPrepare = proofDomain + "/prepare"
	proofIssue   = proofDomain + "/issue"
	proofCleanup = proofDomain + "/cleanup"
	proofPurpose = "peer_absent"
	proofFresh   = 120 * time.Second
	proofWindow  = 600 * time.Second
)

var (
	errProofSignature = errors.New("signature")
	errProofBinding   = errors.New("binding")
	errProofWindow    = errors.New("window")
	errProofOrder     = errors.New("order")
	errProofHistory   = errors.New("history")
	errProofScope     = errors.New("scope")
	errProofEvidence  = errors.New("evidence")
	errProofPresent   = errors.New("unexpected_peer_present")
)

func proofHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func proofDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// All inputs to this encoder are concrete structs of strings, integers and
// booleans. Unsupported fields in a future revision are a programming error.
func proofJSON(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func proofID(id string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && len(raw) == 16 && base64.RawURLEncoding.EncodeToString(raw) == id
}

func proofStamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func proofTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.IsZero() || proofStamp(t) != s {
		return time.Time{}, errProofWindow
	}
	return t, nil
}

type proofClock struct {
	UTC     time.Time
	Elapsed time.Duration // Independent of wall time. The test advances both explicitly.
}

func (c proofClock) validAfter(last proofClock) bool {
	return !c.UTC.IsZero() && !c.UTC.Before(last.UTC) && c.Elapsed >= last.Elapsed
}

func (c proofClock) ageSince(then proofClock) time.Duration {
	return max(c.UTC.Sub(then.UTC), c.Elapsed-then.Elapsed)
}

type proofPolicy struct {
	Schema, Purpose, Operator, Environment, Boot, KeyID, DraftHash, Router string
}

// A registry is pinned outside all incoming messages. Its key and policy are
// copied by value. Tests register exactly the synthetic preview in PR 202.
type proofRegistry struct {
	Policy          proofPolicy
	Public          [ed25519.PublicKeySize]byte
	Online, Revoked bool
}

type proofSeal struct {
	Message   []byte
	Signature []byte
}

func proofInput(domain string, message []byte) []byte {
	digest := sha256.Sum256(message)
	return append([]byte(domain+"\n"), digest[:]...)
}

func (r proofRegistry) verify(domain string, signed proofSeal, expected any) error {
	if !r.Online || r.Revoked || r.Policy.KeyID != proofHash(r.Public[:]) ||
		r.Policy.Schema != proofDomain || r.Policy.Purpose != proofPurpose ||
		r.Policy.Operator != "maintainer" || !proofDigest(r.Policy.Environment) || !proofID(r.Policy.Boot) ||
		!proofDigest(r.Policy.DraftHash) || !proofDigest(r.Policy.Router) {
		return errProofScope
	}
	if len(signed.Message) == 0 || len(signed.Message) > 64*1024 ||
		len(signed.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(r.Public[:], proofInput(domain, signed.Message), signed.Signature) {
		return errProofSignature
	}
	// Reconstruct expected bytes from independent observations. Do not
	// deserialize an untrusted message into the source of its own truth.
	// Different casing, duplicate members and extra fields all fail here.
	if !bytes.Equal(signed.Message, proofJSON(expected)) {
		return errProofBinding
	}
	return nil
}

type proofBefore struct {
	Controller                            string
	At                                    proofClock
	Snapshot                              string
	Classes                               int
	Clean, Isolated, StopReady, Exclusive bool
	Readings                              [2]proofReading
}

type proofA struct {
	Policy                                               proofPolicy
	Nonce, BeforeHash, SignedAt, StartBy                 string
	AcceptDropPrivileges, AcceptFilesystem, AcceptParser bool
	Scope                                                string
}

func proofPrepareBody(p proofPolicy, nonce string, before proofBefore, signed time.Time) proofA {
	return proofA{p, nonce, proofHash(proofJSON(before)), proofStamp(signed),
		proofStamp(signed.Add(proofFresh)), true, true, true, "prepare_once_and_owned_cleanup"}
}

type proofManifest struct {
	Attempt, Expires string
}

type proofAnchor struct {
	Name  string
	Inode uint64
}

type proofCandidate struct {
	PrepareHash, ManifestHash, Attempt, Expires string
	Anchors                                     [3]proofAnchor
	References                                  [7]string
}

// These are logical labels in the in-memory fixture, never host pathnames.
func proofDerive(aHash string, manifest []byte, inodes [3]uint64) (proofCandidate, error) {
	var m proofManifest
	if len(manifest) > 4096 || json.Unmarshal(manifest, &m) != nil || !bytes.Equal(proofJSON(m), manifest) || !proofID(m.Attempt) {
		return proofCandidate{}, errProofBinding
	}
	if _, err := proofTime(m.Expires); err != nil {
		return proofCandidate{}, err
	}
	c := proofCandidate{PrepareHash: aHash, ManifestHash: proofHash(manifest), Attempt: m.Attempt, Expires: m.Expires}
	prefix := "wyc1c" + proofHash([]byte("winkyou-c1c-anchor/1\n" + m.Attempt))[:8]
	seen := map[uint64]bool{}
	for i, suffix := range []string{"-i", "-t", "-r"} {
		if inodes[i] == 0 || seen[inodes[i]] {
			return proofCandidate{}, errProofScope
		}
		seen[inodes[i]] = true
		c.Anchors[i] = proofAnchor{prefix + suffix, inodes[i]}
	}
	for i, name := range []string{"credential", "initiator-request", "initiator-config", "responder-request", "responder-config", "host-pin", "ssh-identity"} {
		c.References[i] = fmt.Sprintf("fixture/%s/%s", m.Attempt, name)
	}
	return c, nil
}

type proofReading struct {
	Role, Scope, Pairing, Campaign, Trip, Slots   string
	Pending, Claimed, Used                        bool
	PendingValid, ClaimedValid                    bool
	OrdinaryBlocked, CampaignBlocked, TripBlocked bool
	JournalHash, TripHash                         string
	JournalBytes                                  int64
}

func (r proofReading) clear(role string) bool {
	return r.Role == role && proofDigest(r.Scope) && r.Pairing == "ready" && r.Campaign == "ready" &&
		r.Trip == "clear" && !r.TripBlocked && r.Slots == "absent" && r.PendingValid && r.ClaimedValid &&
		!r.Pending && !r.Claimed && !r.OrdinaryBlocked && !r.CampaignBlocked && !r.Used &&
		r.JournalBytes > 0 && proofDigest(r.JournalHash) && proofDigest(r.TripHash)
}

func proofClear(readings [2]proofReading) bool {
	return readings[0].clear("initiator") && readings[1].clear("responder") && readings[0].Scope != readings[1].Scope
}

type proofVerification struct {
	PrepareHash, CandidateHash, HistoryHash string
	Readings                                [2]proofReading
	Pairings, Controllers                   int
}

type proofB struct {
	Policy                                                       proofPolicy
	Nonce, Attempt, PrepareHash, CandidateHash, VerificationHash string
	SignedAt, NotBefore, NotAfter, Scope                         string
}

func proofIssueBody(p proofPolicy, nonce string, c proofCandidate, v proofVerification, at time.Time) proofB {
	return proofB{p, nonce, c.Attempt, c.PrepareHash, proofHash(proofJSON(c)), proofHash(proofJSON(v)),
		proofStamp(at), proofStamp(at), c.Expires, "ledger_each_once_router_once_initiator_once_stop_before_commit"}
}

type proofOwner struct {
	Envelope, Image string
	PID, Start, Net uint64
}

type proofCleanupBody struct {
	Policy                                                      proofPolicy
	Nonce, Attempt, FirstStop, HistoryHash, SignedAt, AfterHash string
	Owner                                                       proofOwner
	Elapsed                                                     time.Duration
}
