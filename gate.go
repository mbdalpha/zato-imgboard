package main

import (
	"net/http"
	"sync"
	"time"
)

// gate limits reading: a per-address allowance each minute, and a cap on how
// many requests are worked on at once.
type gate struct {
	mu    sync.Mutex
	since time.Time
	n     map[string]int
	slots chan struct{}
}

func newGate() *gate { return &gate{n: map[string]int{}, slots: make(chan struct{}, 64)} }

func (g *gate) ok(key string, max int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Starting over when full keeps memory flat; the slots still protect the box.
	if now := time.Now(); now.Sub(g.since) >= time.Minute || len(g.n) >= 100_000 {
		g.since, g.n = now, map[string]int{}
	}
	g.n[key]++
	return g.n[key] <= max
}

const (
	pagesPerMinute  = 90
	imagesPerMinute = 900 // a full thread can show 250 thumbnails
)

func (s *server) limited(kind string, max int, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.gate.ok(kind+s.ip(r), max) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests, wait a minute", http.StatusTooManyRequests)
			return
		}
		select {
		case s.gate.slots <- struct{}{}:
			defer func() { <-s.gate.slots }()
			h(w, r)
		default:
			w.Header().Set("Retry-After", "5")
			http.Error(w, "busy, try again in a moment", http.StatusServiceUnavailable)
		}
	}
}
