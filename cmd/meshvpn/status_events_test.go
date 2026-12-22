package main

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

type publishedEvent struct {
	typ  string
	data any
}

// recordPublisher stands in for the local API server.
type recordPublisher struct {
	mu     sync.Mutex
	events []publishedEvent
}

func (r *recordPublisher) Publish(eventType string, data any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, publishedEvent{typ: eventType, data: data})
}

func (r *recordPublisher) take() []publishedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.events
	r.events = nil
	return out
}

func eventTypes(evs []publishedEvent) []string {
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ev.typ)
	}
	return out
}

func TestStatusWriterPublishesOnlyRealChanges(t *testing.T) {
	sw := newStatusWriter(t.TempDir(), "tun", nil, 0, nil)
	rec := &recordPublisher{}
	sw.setEvents(rec)

	sw.setState(statusConnecting)
	if got := eventTypes(rec.take()); len(got) != 1 || got[0] != spec.EventStatusChanged {
		t.Fatalf("state change must publish one status_changed, got %v", got)
	}

	// Timing-only writes must not produce events.
	sw.setState(statusConnecting)
	sw.refresh()
	if got := rec.take(); len(got) != 0 {
		t.Fatalf("unchanged state published %v", eventTypes(got))
	}

	sw.setError("path p1 failed: timeout")
	evs := rec.take()
	if got := eventTypes(evs); len(got) != 2 || got[0] != spec.EventStatusChanged || got[1] != spec.EventError {
		t.Fatalf("error must publish status_changed and error, got %v", got)
	}
	msg, ok := evs[1].data.(spec.MessageData)
	if !ok || msg.Message != "path p1 failed: timeout" || msg.Code != "agent_error" {
		t.Fatalf("unexpected error payload: %#v", evs[1].data)
	}
}

func TestStatusWriterPublishesBundleAndSoftExpiry(t *testing.T) {
	sw := newStatusWriter(t.TempDir(), "tun", nil, 0, nil)
	rec := &recordPublisher{}
	sw.setEvents(rec)

	sw.setBundleMeta(7, time.Now().Add(-time.Hour))
	evs := rec.take()
	var sawBundle, sawWarning bool
	for _, ev := range evs {
		switch ev.typ {
		case spec.EventBundleUpdated:
			d, ok := ev.data.(spec.BundleUpdatedData)
			sawBundle = ok && d.BundleSeq == 7 && d.BundleSoftExpired
		case spec.EventWarning:
			m, ok := ev.data.(spec.MessageData)
			sawWarning = ok && m.Code == "bundle_soft_expired"
		}
	}
	if !sawBundle || !sawWarning {
		t.Fatalf("soft expiry must publish bundle_updated and warning, got %v", eventTypes(evs))
	}
}

func TestStatusWriterEventsPassAudit(t *testing.T) {
	sw := newStatusWriter(t.TempDir(), "tun", nil, 0, nil)
	rec := &recordPublisher{}
	sw.setEvents(rec)
	sw.setBundleMeta(3, time.Now().Add(-time.Minute))
	sw.setError("path p2 failed: refused")
	sw.setState(statusStopped)

	evs := rec.take()
	if len(evs) == 0 {
		t.Fatal("expected published events")
	}
	for _, ev := range evs {
		// Every published payload must survive the same audit as the wire frame.
		data, err := json.Marshal(ev.data)
		if err != nil {
			t.Fatalf("marshal %s: %v", ev.typ, err)
		}
		frame, err := json.Marshal(spec.EventFrame{V: spec.ProtocolVersion, ID: "a", Event: ev.typ, Seq: 1, TS: "2026-12-23T00:00:00Z", Data: data})
		if err != nil {
			t.Fatalf("marshal frame: %v", err)
		}
		if err := spec.AuditAgentMessage(frame); err != nil {
			t.Fatalf("%s failed audit: %v", ev.typ, err)
		}
	}
}
