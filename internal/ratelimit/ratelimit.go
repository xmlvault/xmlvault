// Package ratelimit est un seau à jetons par clé (adresse IP), borné en
// mémoire.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter : burst requêtes par clé, puis une regagnée toutes les interval.
type Limiter struct {
	mu       sync.Mutex
	burst    float64
	interval time.Duration
	max      int // nombre de clés suivies au plus
	buckets  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New : burst tentatives, puis une regagnée toutes les interval.
func New(burst int, interval time.Duration) *Limiter {
	return &Limiter{burst: float64(burst), interval: interval, max: 100_000, buckets: map[string]*bucket{}}
}

// Allow consomme un jeton pour key ; false si le seau est vide.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.max {
			l.prune(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last); el > 0 {
		b.tokens = min(l.burst, b.tokens+float64(el)/float64(l.interval))
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// prune oublie les seaux pleins (inactifs) ; à défaut, tout : mieux vaut
// relâcher la limite que de croître sans borne.
func (l *Limiter) prune(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+float64(now.Sub(b.last))/float64(l.interval) >= l.burst {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= l.max {
		clear(l.buckets)
	}
}
