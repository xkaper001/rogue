package engine

import (
	"context"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/proxy"
)

const (
	logPause   = 10 * time.Second // between two entries in the log
	mostPlaces = 500              // different destinations, for as long as the proxy is on
)

// trafficLog writes down where the traffic proxy went. Each destination counts
// once, and several share an entry, so that heavy browsing cannot fill the log.
type trafficLog struct {
	e *Engine

	mu      sync.Mutex
	seen    map[string]bool
	opened  []string
	blocked []casefile.Blocked
	waiting *time.Timer
}

func newTrafficLog(e *Engine) *trafficLog { return &trafficLog{e: e, seen: map[string]bool{}} }

// open notes a destination that was reached.
func (l *trafficLog) open(place string) {
	l.note(place, func(more bool) {
		if more {
			place = "more places than are listed here"
		}
		l.opened = append(l.opened, place)
	})
}

// block notes one that was not, and reports whether that is new.
func (l *trafficLog) block(b casefile.Blocked) bool {
	return l.note("not "+b.String(), func(more bool) {
		if more {
			b = casefile.Blocked{Address: "more places than are listed here", Protocol: b.Protocol}
		}
		l.blocked = append(l.blocked, b)
	})
}

func (l *trafficLog) note(key string, add func(more bool)) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[key] || len(l.seen) > mostPlaces {
		return false
	}
	l.seen[key] = true
	add(len(l.seen) > mostPlaces)
	if l.waiting == nil {
		l.waiting = time.AfterFunc(logPause, func() { l.e.background(l.save) })
	}
	return true
}

// save writes what was collected.
func (l *trafficLog) save() {
	l.mu.Lock()
	opened, blocked := l.opened, l.blocked
	l.opened, l.blocked = nil, nil
	if l.waiting != nil {
		l.waiting.Stop()
		l.waiting = nil
	}
	l.mu.Unlock()
	if err := l.e.c.AddTraffic(context.Background(), opened, blocked); err != nil {
		l.e.emit(Event{Note: "where the traffic proxy went could not be saved: " + err.Error()})
	}
}

// passed hears about every connection through the proxy.
func (e *Engine) passed(r proxy.Report) {
	e.traffic.mu.Lock()
	l := e.traffic.log
	e.traffic.mu.Unlock()
	if l == nil {
		return
	}
	switch {
	case r.Problem == nil:
		l.open(r.To.String())
	case r.Refused:
		place := r.To.Host
		if place == "" {
			place = r.To.Addr.String()
		}
		if l.block(casefile.Blocked{Address: place, Protocol: "tcp", First: int(r.To.Port), Last: int(r.To.Port)}) {
			e.emit(Event{Note: "the traffic proxy did not let a connection to " + r.To.String() + " through: " + r.Problem.Error()})
		}
	}
}
