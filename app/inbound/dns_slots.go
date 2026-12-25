package inbound

import "sync"

// dnsSlots outlives individual policies. Lowering the limit leaves current
// leases intact and blocks new admissions until usage drops below the limit.
type dnsSlots struct {
	mu          sync.Mutex
	limit, used int
}

func (s *dnsSlots) acquire() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used >= s.limit {
		return false
	}
	s.used++
	return true
}

func (s *dnsSlots) release() {
	s.mu.Lock()
	s.used--
	s.mu.Unlock()
}

func (s *dnsSlots) resize(limit int) *dnsSlots {
	if s == nil {
		return &dnsSlots{limit: limit}
	}
	s.mu.Lock()
	s.limit = limit
	s.mu.Unlock()
	return s
}
