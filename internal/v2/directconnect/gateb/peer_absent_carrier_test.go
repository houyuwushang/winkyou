package gateb

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	"winkyou/internal/governor"
	"winkyou/internal/v2/directattempt"
	"winkyou/internal/v2/hardnatbudget"
	"winkyou/internal/v2/hardnatplan"
	"winkyou/internal/v2/oobcarrier"
)

// Unlike a carrier witness, raw reads include incomplete frame prefixes.
// A transport error after a single inbound byte is never proof of absence.
type proofStream struct {
	mu              sync.Mutex
	input           *bytes.Reader
	in, out, closes int
}

func (p *proofStream) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, err := p.input.Read(b)
	p.in += n
	return n, err
}

func (p *proofStream) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.out += len(b)
	return len(b), nil
}

func (p *proofStream) SetDeadline(time.Time) error { return nil }
func (p *proofStream) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closes++
	return nil
}

type proofObservation struct {
	Class, Stage           string
	Received, Sent, Closes int
	Witness                oobcarrier.Witness
}

func observeProof(ctx context.Context, machine *governor.Governor, id string, wire []byte) (obs proofObservation, err error) {
	// Reserve the exact product envelope. No packet factory or commit
	// authority is constructed. No caller-supplied stream can reach this path.
	env, err := hardnatbudget.For(hardnatplan.ProfilePredictiveEdm, hardnatplan.ResourcePredictive)
	if err != nil {
		return obs, err
	}
	peer, err := machine.AcquirePeer("peer-absent-memory")
	if err != nil {
		return obs, err
	}
	defer func() { err = errors.Join(err, peer.Close()) }()
	attempt, err := peer.AcquireAttempt(ctx, governor.AttemptRequest{
		ID: id, Operation: governor.OperationPrediction, Cost: env.Cost,
	})
	if err != nil {
		return obs, err
	}
	defer func() { err = errors.Join(err, attempt.Close()) }()
	stream := &proofStream{input: bytes.NewReader(wire)}
	carrier, err := oobcarrier.AdoptHardNAT(oobcarrier.HardNATConfig{
		Lease: attempt, Stream: stream, OOBChannelID: id, Role: directattempt.RoleInitiator,
		PlannerProfile: env.Profile, ResourceClass: env.ResourceClass,
	})
	if err != nil {
		return obs, err
	}
	presence := carrier.AwaitPresence(ctx)
	terminal := carrier.Close()
	obs = proofObservation{Witness: carrier.Witness(), Received: stream.in, Sent: stream.out, Closes: stream.closes}
	if presence == nil {
		return obs, errProofPresent
	}
	r := runtime{config: Config{Machine: machine}}
	var failure *Failure
	if !errors.As(r.classify(StagePresent, presence), &failure) {
		return obs, errProofEvidence
	}
	obs.Class, obs.Stage = failure.Class, failure.Stage
	w := obs.Witness
	if ctx.Err() != nil || failure.CredentialBurned || failure.Retryable ||
		failure.Class != ClassOOBStreamClosed || failure.Stage != StagePresent ||
		!errors.Is(terminal, oobcarrier.ErrCarrierTransport) || errors.Is(terminal, oobcarrier.ErrCarrierDrain) ||
		!w.Closed || !w.Drained || !w.DrainRegistered || w.Deadline || !w.EOF ||
		w.FramesRead != 0 || w.FramesWritten != 1 || obs.Sent == 0 || obs.Received != 0 || obs.Closes != 1 {
		return obs, errProofEvidence
	}
	return obs, nil
}

func (s *proofSession) probe(ctx context.Context, v proofView, machine *governor.Governor, wire []byte) (proofObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty proofObservation
	if err := s.active("ready", v, 60*time.Second); err != nil {
		return empty, err
	}
	if ctx.Err() != nil || !v.Ready || v.Owner != s.owner || v.Readings != s.verified.Readings || machine == nil || len(wire) > 4096 {
		return empty, s.stop(errProofEvidence)
	}
	ctx, cancel := context.WithTimeout(ctx, min(55*time.Second, s.remaining(v.Clock)))
	defer cancel()
	if err := s.record("probe", v.Owner); err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, s.stop(errProofWindow)
	}
	obs, err := observeProof(ctx, machine, s.attempt, wire)
	if err != nil {
		return obs, s.stop(err)
	}
	snapshot := machine.Snapshot()
	if ctx.Err() != nil || snapshot.ActiveAttempts != 0 || snapshot.ActivePeers != 0 || snapshot.HeavyweightAttempts != 0 ||
		snapshot.Reserved != (governor.Resources{}) || snapshot.SafetyTrip.BlocksActiveWork {
		return obs, s.stop(errProofEvidence)
	}
	return obs, s.record("matched", obs)
}
