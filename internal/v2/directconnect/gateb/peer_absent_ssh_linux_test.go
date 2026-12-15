//go:build linux && natlab

package gateb

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"winkyou/internal/governor"
	"winkyou/internal/v2/directattempt"
	"winkyou/internal/v2/gatecrequest"
	"winkyou/internal/v2/hardnatbudget"
	"winkyou/internal/v2/hardnatplan"
	"winkyou/internal/v2/oobcarrier"
	"winkyou/internal/v2/sshassembly"
)

// The CI parent owns a fresh network namespace and independent firewall
// counters. The unprivileged test has no authority to install or change them.
func requirePrivateProof(t *testing.T) {
	t.Helper()
	if os.Getenv("WINKYOU_C1C_PRIVATE_SSH_PROOF") != "1" {
		t.Skip("requires disposable Linux namespace and external counters")
	}
	host := os.Getenv("WINKYOU_C1C_PARENT_NET")
	net, err := os.Readlink("/proc/self/ns/net")
	proofRequire(t, err)
	if os.Geteuid() == 0 || !strings.HasPrefix(host, "net:[") || net == host ||
		os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Fatal("private proof identity missing")
	}
	data, err := os.ReadFile("/proc/net/dev")
	proofRequire(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:") {
		t.Fatal("proof requires loopback alone")
	}
}

func TestPeerAbsentLinuxSSH(t *testing.T) {
	requirePrivateProof(t)
	f := newProof(t)
	f.ready(t)
	machine, dir := newPrivateTestGovernor(t, governor.ProfilePhase1ManualTraversal)
	trip := filepath.Join(dir, "safety-trip.json")
	before, err := os.ReadFile(trip)
	proofRequire(t, err)
	// Neither placeholder is usable for authentication. No server, real key,
	// credential, pairing material or caller-supplied destination is needed.
	files := t.TempDir()
	for _, file := range []string{"identity", "pin"} {
		proofRequire(t, writeProofSlot(filepath.Join(files, file), []byte("synthetic-unused\n")))
	}
	ctx, cancel := context.WithTimeout(context.Background(), hardnatbudget.ActiveEnvelope)
	defer cancel()
	obs, err := f.session.sshProbe(ctx, f.view, machine, files)
	proofRequire(t, err)
	if obs.Class != "oob_stream_closed" || obs.Stage != "present" || !obs.Witness.EOF || obs.Received != 0 {
		t.Fatal("SSH path differs from the frozen peer-absent outcome")
	}
	_, err = f.session.sshProbe(ctx, f.view, machine, files)
	proofReject(t, err, errProofOrder)
	after, err := os.ReadFile(trip)
	proofRequire(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("changed safety latch")
	}
	if _, err := os.Lstat(filepath.Join(dir, "pairing-admission-v1.journal")); !os.IsNotExist(err) {
		t.Fatal("pairing journal present or indeterminate")
	}
	proofRequire(t, machine.Close())
	owner, err := governor.AcquirePreparedNamespace(dir, governor.ScopeMachine, "proof-readback")
	proofRequire(t, err)
	proofRequire(t, owner.Close())
	proofRequire(t, f.session.finish(f.after()))
	t.Log("C1C_PRIVATE_SSH class=oob_stream_closed stage=present ssh_exited=true drained=true owner_reacquired=true journal_absent=true trip_unchanged=true replay_denied=true")
}

func (s *proofSession) sshProbe(parent context.Context, v proofView, machine *governor.Governor, files string) (proofObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel, err := s.reserveProbe(parent, v, machine, 0)
	if err != nil {
		return proofObservation{}, err
	}
	defer cancel()
	obs, err := observePrivateSSH(ctx, machine, s.attempt, files)
	return s.completeProbe(ctx, machine, obs, err)
}

// This second test transport has one fixed loopback target. There is no
// route from a signed field or a supplied stream to the client configuration.
func observePrivateSSH(ctx context.Context, machine *governor.Governor, id, files string) (obs proofObservation, err error) {
	endpoint := netip.MustParseAddrPort("127.0.0.1:40222")
	authority, err := sshassembly.NewLoopbackAuthority(endpoint)
	if err != nil {
		return obs, err
	}
	client, err := sshassembly.BindClientConfig(authority, gatecrequest.SSHConfig{
		Endpoint: endpoint, User: "fixture", IdentityFile: filepath.Join(files, "identity"), KnownHostsFile: filepath.Join(files, "pin"),
	})
	if err != nil {
		return obs, err
	}
	env, err := hardnatbudget.For(hardnatplan.ProfilePredictiveEdm, hardnatplan.ResourcePredictive)
	if err != nil {
		return obs, err
	}
	peer, err := machine.AcquirePeer("peer-absent-ssh")
	if err != nil {
		return obs, err
	}
	defer func() { err = errors.Join(err, peer.Close()) }()
	attempt, err := peer.AcquireAttempt(ctx, governor.AttemptRequest{ID: id, Operation: governor.OperationPrediction, Cost: env.Cost})
	if err != nil {
		return obs, err
	}
	defer func() { err = errors.Join(err, attempt.Close()) }()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > hardnatbudget.ActiveEnvelope {
		return obs, errProofWindow
	}
	stream, err := sshassembly.OpenClient(ctx, sshassembly.Config{
		Lease: attempt, Client: client, PlannerProfile: env.Profile, ResourceClass: env.ResourceClass, ActiveDeadline: deadline,
	})
	if err != nil {
		return obs, err
	}
	carrier, err := oobcarrier.AdoptHardNAT(oobcarrier.HardNATConfig{
		Lease: attempt, Stream: stream, OOBChannelID: id, Role: directattempt.RoleInitiator,
		PlannerProfile: env.Profile, ResourceClass: env.ResourceClass, ActiveDeadline: deadline,
	})
	if err != nil {
		return obs, errors.Join(err, stream.Close())
	}
	presence := carrier.AwaitPresence(ctx)
	terminal := carrier.Close()
	w := stream.Witness()
	if !w.Spawned || !w.Exited || w.Killed || !w.Drained || w.StderrBytes <= 0 || w.StderrBytes > sshassembly.MaxStderrBytes {
		return obs, errProofEvidence
	}
	obs = proofObservation{Witness: carrier.Witness(), Received: w.StdoutBytes, Sent: w.StdinBytes, TransportClosed: w.Exited && w.Drained}
	return classifyProof(ctx, machine, obs, presence, terminal)
}
