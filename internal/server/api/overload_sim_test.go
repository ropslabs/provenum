package api

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// The M4 step 2 acceptance run (2026-12-16, ROADMAP), in simulated time,
// through ingestGate and retryQueue: loadgen -once with 1,000 hosts, at most
// 64 uploads in flight (a refused upload holds its place while it waits), 5
// attempts each, coming back after Retry-After plus up to 1 s of jitter; the
// server with 4 ingest slots and a 15 s IngestWait. An ingest holds its slot
// for an exponentially distributed time with a mean of 2.2 s (999 stored in
// 9 min 13 s on the VM is about 1.8 per second). On the VM, with one queue,
// 999 were stored and 1 was refused on every attempt.
//
// With returns first, no upload is refused on every attempt. When the gate
// cannot tell a return from a first attempt (a new host ID per attempt:
// the single queue before 2026-12-21), uploads are lost, as on the VM.
func TestNoUploadRefusedOnEveryAttempt(t *testing.T) {
	lostSingleQueue := 0
	for seed := range uint64(8) {
		r := simulateUploads(seed+1, true)
		t.Logf("seed %d, returns first: %s", seed+1, r)
		if r.lost != 0 {
			t.Errorf("seed %d: %d uploads refused on all %d attempts", seed+1, r.lost, simAttempts)
		}
		s := simulateUploads(seed+1, false)
		t.Logf("seed %d, one queue: %s", seed+1, s)
		lostSingleQueue += s.lost
	}
	if lostSingleQueue == 0 {
		t.Error("with one queue no upload was lost: the simulation no longer shows the loss it guards against")
	}
}

const simAttempts = 5

type simResult struct {
	stored, lost, retried int
	last                  time.Duration
}

func (r simResult) String() string {
	return fmt.Sprintf("stored %d, refused on every attempt %d, retried %d, last answer after %s",
		r.stored, r.lost, r.retried, r.last.Round(time.Second))
}

type simUpload struct {
	host    int
	attempt int
	slot    *slotWaiter
	gen     int // invalidates the deadline of an earlier attempt
}

type simEvent struct {
	at   time.Duration
	kind int // simArrive, simRelease or simDeadline
	up   *simUpload
	gen  int
	seq  int
}

const (
	simArrive = iota
	simRelease
	simDeadline
)

type simEvents []simEvent

func (e simEvents) Len() int { return len(e) }
func (e simEvents) Less(i, j int) bool {
	if e[i].at != e[j].at {
		return e[i].at < e[j].at
	}
	return e[i].seq < e[j].seq
}
func (e simEvents) Swap(i, j int) { e[i], e[j] = e[j], e[i] }
func (e *simEvents) Push(x any)   { *e = append(*e, x.(simEvent)) } //nolint:errcheck,forcetypeassert // only simEvents are pushed
func (e *simEvents) Pop() any {
	old := *e
	x := old[len(old)-1]
	*e = old[:len(old)-1]
	return x
}

// simulateUploads runs the acceptance upload once. With sameHost false,
// every attempt comes with a new host ID, so the gate sees no returns.
func simulateUploads(seed uint64, sameHost bool) simResult {
	const (
		hosts       = 1000
		concurrency = 64
		slots       = 4
		wait        = 15 * time.Second
		hold        = 2200 * time.Millisecond
	)
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(seed, 2))
	var (
		res     simResult
		gate    = newIngestGate(slots)
		q       retryQueue
		ev      simEvents
		seq     int
		started int
		ids     = hosts
		waiting = map[*simUpload]bool{}
	)
	push := func(at time.Duration, kind int, up *simUpload) {
		seq++
		heap.Push(&ev, simEvent{at: at, kind: kind, up: up, gen: up.gen, seq: seq})
	}
	hostID := func(up *simUpload) string { return fmt.Sprint(up.host) }
	startNext := func(at time.Duration) {
		if started < hosts {
			push(at, simArrive, &simUpload{host: started, attempt: 1})
			started++
		}
	}
	admit := func(at time.Duration, up *simUpload) {
		gate.admitted(hostID(up))
		push(at+time.Duration(rng.ExpFloat64()*float64(hold)), simRelease, up)
	}
	for range concurrency {
		startNext(0)
	}
	for ev.Len() > 0 {
		e := heap.Pop(&ev).(simEvent) //nolint:errcheck,forcetypeassert // only simEvents are pushed
		now := base.Add(e.at)
		up := e.up
		switch e.kind {
		case simArrive:
			up.slot = &slotWaiter{granted: make(chan struct{})}
			if gate.take(up.slot, hostID(up), now) {
				admit(e.at, up)
				continue
			}
			q.waiting(1)
			waiting[up] = true
			up.gen++
			seq++
			heap.Push(&ev, simEvent{at: e.at + wait, kind: simDeadline, up: up, gen: up.gen, seq: seq})
		case simRelease: // the ingest is done, and so is its host
			res.stored++
			res.last = e.at
			q.released(now)
			gate.release()
			for w := range waiting {
				if w.slot.done.Load() {
					delete(waiting, w)
					q.waiting(-1)
					admit(e.at, w)
				}
			}
			startNext(e.at)
		case simDeadline: // waited IngestWait: refused with Retry-After
			if !waiting[up] || e.gen != up.gen {
				continue
			}
			delete(waiting, up)
			q.waiting(-1)
			if !gate.leave(up.slot) {
				panic("granted without a release")
			}
			after := q.next(now, slots)
			gate.refused(hostID(up), now, now.Add(after))
			if up.attempt == simAttempts {
				res.lost++
				res.last = e.at
				startNext(e.at)
				continue
			}
			res.retried++
			up.attempt++
			if !sameHost {
				up.host = ids
				ids++
			}
			push(e.at+after+time.Duration(rng.Int64N(int64(time.Second))), simArrive, up)
		}
	}
	return res
}
