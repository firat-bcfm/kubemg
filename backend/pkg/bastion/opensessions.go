package bastion

import "sync"

// openSessions counts the interactive sessions (exec, attach, port-forward, the
// browser shell) this process is carrying, per person and cluster.
//
// Nothing can end one person's open sessions, and a change to their access does
// not reach a session already open. So turning read-only mode on says how many
// there are. It counts what this process carries; a watch or a followed log is
// left out, because it can only read.
type openSessions struct {
	mu     sync.Mutex
	counts map[sessionOwner]int
}

type sessionOwner struct{ userID, clusterID uint }

// begin counts a session and returns what un-counts it.
func (o *openSessions) begin(userID, clusterID uint) (end func()) {
	owner := sessionOwner{userID, clusterID}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.counts == nil {
		o.counts = map[sessionOwner]int{}
	}
	o.counts[owner]++
	return func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.counts[owner]--; o.counts[owner] <= 0 {
			delete(o.counts, owner)
		}
	}
}

// BeginSession counts one session a person has open on a cluster, until the
// returned function is called.
func (p *Proxy) BeginSession(userID, clusterID uint) (end func()) {
	return p.sessions.begin(userID, clusterID)
}

// OpenSessions is how many sessions a person has open, by cluster id.
func (p *Proxy) OpenSessions(userID uint) map[uint]int {
	p.sessions.mu.Lock()
	defer p.sessions.mu.Unlock()
	out := map[uint]int{}
	for owner, count := range p.sessions.counts {
		if owner.userID == userID {
			out[owner.clusterID] = count
		}
	}
	return out
}
