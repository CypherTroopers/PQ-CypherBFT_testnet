package reconfig

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/cypherium/cypher/PQ"
	"github.com/cypherium/cypher/common"
	"github.com/cypherium/cypher/core"
	"github.com/cypherium/cypher/crypto"
	"github.com/cypherium/cypher/params"
	"github.com/cypherium/cypher/reconfig/bftview"
	"github.com/cypherium/cypher/reconfig/hotstuff"
)

// Delay only the handoff from an authenticated NewView to the real proposer.
// Capture Prepare instead of sending it so the next deadline can also expire.
type pqTimeoutLeader struct {
	*Service
	prepare *hotstuff.HotstuffMessage
}

func (l *pqTimeoutLeader) Propose() (error, []byte, []byte, []byte) {
	time.Sleep(2 * time.Second)
	synctest.Wait()
	return l.Service.Propose()
}

func (l *pqTimeoutLeader) Broadcast(m *hotstuff.HotstuffMessage) []error {
	l.prepare = m
	return nil
}

func TestPQNewViewBeforeTimeout(t *testing.T) {
	r := newPQRotationTest(t)
	s := r.service
	s.keyService.candidatepool = core.NewCandidatePool(r.ReconfigBackend, r.eventMux, r.chainDb)
	s.updateCurrentView(nil, nil, false)
	cm := bftview.GetCurrentMember()
	leader := cm.List[1]
	bftview.SetServerInfo("", leader.Public)
	s.pqKey = r.keys[leader.Public]
	s.setRunState(1)
	defer s.setRunState(0)
	view := s.GetCurrentView()
	view.LeaderIndex = 1
	data := view.EncodeToBytes()
	voters, err := s.PQVoters(data)
	if err != nil || voters == nil {
		t.Fatal("voters", err)
	}
	synctest.Test(t, func(t *testing.T) {
		vote := func(i int) *hotstuff.HotstuffMessage {
			t.Helper()
			member := cm.List[i]
			id := pq.NodeID(s.kbc.Config(), "", member.Public)
			pub, sig, err := voters.Sign(r.keys[member.Public], id, pq.NewView, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			return &hotstuff.HotstuffMessage{Code: hotstuff.MsgNewView, Number: view.TxNumber + 1,
				ViewId: crypto.Keccak256Hash([]byte(s.Self()), data), Id: id, PubKey: pub, DataA: data, DataB: sig}
		}
		s.hotstuffMsgQ, s.hotstuffWake = common.QueueNew(), make(chan struct{}, 1)
		app := &pqTimeoutLeader{Service: s}
		s.protocolMng = hotstuff.NewHotstuffProtocolManager(app, nil, nil)
		start := time.Now()
		timer := &paceMakerTimer{service: s, config: s.kbc.Config(), startTime: start}
		s.pacetMakerTimer = timer
		done := make(chan struct{})
		go func() { defer close(done); timer.loopTimer() }()
		defer func() { timer.close(); <-done }()
		time.Sleep(params.PaceMakerTimeout - time.Second)
		synctest.Wait()

		// The other validators can reach a quorum without the leader's own vote.
		q := hotstuff.CalcThreshold(voters.Size())
		for i := 2; i <= q; i++ {
			if err := s.handleProtocolMessage(vote(i)); err != hotstuff.ErrInsufficientQC {
				t.Fatal("below quorum", i, err)
			}
		}
		if err := s.handleProtocolMessage(vote(2)); err != hotstuff.ErrInsufficientQC {
			t.Fatal("duplicate vote", err)
		}
		bad := vote(q + 1)
		bad.DataB[0] ^= 1
		if err := s.handleProtocolMessage(bad); err != hotstuff.ErrQCVerification {
			t.Fatal("forged vote", err)
		}
		if got, _, _, _ := timer.get(); got != start || s.GetCurrentView().LeaderIndex != 0 || app.prepare != nil {
			t.Fatal("unconfirmed votes changed the timer or leader")
		}

		if err := s.handleProtocolMessage(vote(q + 1)); err != nil {
			// Let the proposer's delayed retry finish inside the test clock.
			time.Sleep(3 * time.Second)
			synctest.Wait()
			t.Fatalf("NewView leader 1, local leader %d, proposal failed: %v", s.GetCurrentView().LeaderIndex, err)
		}
		m := app.prepare
		if m == nil || m.Code != hotstuff.MsgPrepare || !view.EqualAll(s.GetCurrentView()) || s.hotstuffMsgQ.Len() != 0 ||
			!voters.VerifyQC(pq.NewView, data, m.DataC, m.DataD, q) ||
			!voters.Verify(1, pq.Proposal, m.DataB, m.DataF, m.DataA) {
			t.Fatalf("expected a signed Prepare from the elected leader with %d votes", q)
		}
		// Withhold Prepare delivery. A stalled leader must still time out.
		time.Sleep(params.PaceMakerTimeout - 3*time.Second)
		synctest.Wait()
		if !view.EqualAll(s.GetCurrentView()) {
			t.Fatal("timed out too early")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if s.GetCurrentView().LeaderIndex != 2 || s.hotstuffMsgQ.Len() != 1 {
			t.Fatal("next timeout did not advance exactly once to leader 2")
		}
	})
}

// Exercise the gap between loopTimer's clock sample and its leader update.
func TestPQStaleTimeout(t *testing.T) {
	for _, first := range []string{"quorum", "timer", "concurrent"} {
		t.Run(first, func(t *testing.T) {
			r := newPQRotationTest(t)
			s := r.service
			s.keyService.candidatepool = core.NewCandidatePool(r.ReconfigBackend, r.eventMux, r.chainDb)
			s.updateCurrentView(nil, nil, false)
			s.hotstuffMsgQ, s.hotstuffWake = common.QueueNew(), make(chan struct{}, 1)
			bftview.SetServerInfo("", bftview.GetCurrentMember().List[1].Public)
			s.setRunState(1)
			defer s.setRunState(0)
			start := time.Now().Add(-params.PaceMakerTimeout - time.Second)
			timer := &paceMakerTimer{service: s, config: s.kbc.Config(), startTime: start}
			s.pacetMakerTimer = timer
			v := s.GetCurrentView()
			v.LeaderIndex = 1
			announce := func() {
				t.Helper()
				if err := s.OnNewView(v.EncodeToBytes(), nil); err != nil {
					t.Fatal(err)
				}
			}
			var expired bool
			switch first {
			case "quorum":
				announce()
				expired = timer.expire(start, false)
				if expired {
					t.Fatal("old timeout superseded the quorum")
				}
			case "timer":
				expired = timer.expire(start, false)
				before, _, _, _ := timer.get()
				announce()
				if after, _, _, _ := timer.get(); !expired || after != before {
					t.Fatal("same leader extended its deadline")
				}
			case "concurrent":
				result := make(chan bool, 1)
				go func() { result <- timer.expire(start, false) }()
				announce()
				expired = <-result
			}
			if timer.expire(start, true) || timer.expire(start, false) || !v.EqualAll(s.GetCurrentView()) {
				t.Fatal("replayed timeout advanced the leader")
			}
			want := 0
			if expired {
				want = 1
			}
			current, _, _, retries := timer.get()
			if current == start || retries != want || s.hotstuffMsgQ.Len() != want {
				t.Fatal("wrong deadline, retry count or queued views")
			}
			timer.stop()
			v.LeaderIndex = 2
			announce()
			if _, stopped, _, _ := timer.get(); !stopped || timer.expire(current, false) {
				t.Fatal("stopped pacemaker restarted")
			}
		})
	}
}
