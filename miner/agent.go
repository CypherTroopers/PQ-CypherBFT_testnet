// Copyright 2015 The go-ethereum Authors
// Copyright 2017 The cypherBFT Authors
// This file is part of the cypherBFT library.
//
// The cypherBFT library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The cypherBFT library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the cypherBFT library. If not, see <http://www.gnu.org/licenses/>.

package miner

import (
	"sync"

	"github.com/cypherium/cypher/consensus"
	"github.com/cypherium/cypher/core/types"
	"github.com/cypherium/cypher/log"
)

type CpuAgent struct {
	mu sync.Mutex

	workCh   chan *Work
	stop     chan struct{}
	done     chan struct{}
	returnCh chan<- *Result

	chain  types.ChainReader
	engine consensus.Engine
}

func NewCpuAgent(chain types.ChainReader, engine consensus.Engine) *CpuAgent {
	agent := &CpuAgent{
		chain:  chain,
		engine: engine,
		workCh: make(chan *Work, 1),
	}
	return agent
}

func (self *CpuAgent) Work() chan<- *Work            { return self.workCh }
func (self *CpuAgent) SetReturnCh(ch chan<- *Result) { self.returnCh = ch }

func (self *CpuAgent) Start() {
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.stop != nil {
		return
	}
	self.stop, self.done = make(chan struct{}), make(chan struct{})
	go self.update(self.stop, self.done)
}

func (self *CpuAgent) Stop() {
	self.mu.Lock()
	defer self.mu.Unlock()
	if self.stop == nil {
		return
	}
	close(self.stop)
	// Join the dispatcher before a restart can reuse workCh. Building a
	// dataset can take minutes, so do not wait for a canceled seal here.
	<-self.done
	self.stop = nil
	select {
	case <-self.workCh:
	default:
	}
}

func (self *CpuAgent) update(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	var abort chan struct{}
	var obsolete <-chan struct{}
	cancel := func() {
		if abort != nil {
			close(abort)
			abort, obsolete = nil, nil
		}
	}
	defer cancel()
	for {
		select {
		case work := <-self.workCh:
			cancel()
			abort, obsolete = make(chan struct{}), work.cancel
			go self.mine(work, abort)
		case <-obsolete:
			cancel()
		case <-stop:
			return
		}
	}
}

func (self *CpuAgent) mine(work *Work, stop <-chan struct{}) {
	log.Info("CpuAgent.mine")
	if result, err := self.engine.SealCandidate(work.candidate, stop); result != nil {
		log.Info("Successfully sealed new candidate", "nonce", work.candidate.KeyCandidate.Nonce.Uint64(), "mixdigest", work.candidate.KeyCandidate.MixDigest.Hex())

		self.returnCh <- &Result{work, result}
	} else {
		if err != nil {
			log.Warn("Candidate sealing failed", "err", err)
		}
		self.returnCh <- &Result{Work: work}
	}
}
