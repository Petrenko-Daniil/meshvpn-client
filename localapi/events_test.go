package localapi

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

// readAgentEvent reads one event frame, audits it and decodes it.
func readAgentEvent(t *testing.T, conn net.Conn) spec.EventFrame {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	raw, err := spec.ReadFrame(conn, spec.MaxAgentFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if err := spec.AuditAgentMessage(raw); err != nil {
		t.Fatalf("AuditAgentMessage failed on %s: %v", raw, err)
	}
	resp, ev, err := spec.DecodeAgentMessage(raw)
	if err != nil || ev == nil || resp != nil {
		t.Fatalf("expected an event frame, got %s (err %v)", raw, err)
	}
	return *ev
}

func subscribe(t *testing.T, ln *pipeListener, id, params string) (net.Conn, spec.Response) {
	t.Helper()
	conn := ln.dial()
	resp, _ := exchange(t, conn, `{"v":1,"id":"`+id+`","cmd":"events","params":`+params+`}`)
	return conn, resp
}

func TestEventsSubscribeFiltersByType(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: time.Hour,
	})
	conn, resp := subscribe(t, ln, "sub-1", `{"types":["status_changed"]}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}
	res, err := spec.DecodeEventsResult(resp.Result)
	if err != nil || !res.Subscribed || res.Status.State == "" {
		t.Fatalf("unexpected events result: %+v (err %v)", res, err)
	}

	srv.Publish(spec.EventPathChanged, spec.PathChangedData{PathID: "p1", Server: "entry-a", Transport: "tcp", PathState: "healthy"})
	srv.Publish(spec.EventStatusChanged, spec.StatusReport{State: spec.StateConnected, Running: true})

	ev := readAgentEvent(t, conn)
	if ev.Event != spec.EventStatusChanged || ev.Seq != 1 || ev.Dropped != 0 || ev.ID != "sub-1" {
		t.Fatalf("expected first status_changed with seq 1, got %+v", ev)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	if _, err := spec.DecodeEvent(raw); err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
}

func TestEventsDroppedCountIsReportedAndAuditedFramesAreNotSent(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: time.Hour,
	})
	conn, resp := subscribe(t, ln, "sub-2", `{}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}

	// The message carries an address, so the audit must reject this frame.
	srv.Publish(spec.EventWarning, spec.MessageData{Code: "x", Message: "peer 192.0.2.10 unreachable"})
	srv.Publish(spec.EventStatusChanged, spec.StatusReport{State: spec.StateStopped})

	ev := readAgentEvent(t, conn)
	if ev.Event != spec.EventStatusChanged {
		t.Fatalf("audit-rejected warning must not be sent, got %s", ev.Event)
	}
	if ev.Seq != 1 || ev.Dropped != 1 {
		t.Fatalf("expected seq 1 with dropped 1, got seq %d dropped %d", ev.Seq, ev.Dropped)
	}
}

func TestEventsStatusPayloadIsSanitized(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: time.Hour,
	})
	conn, _ := subscribe(t, ln, "sub-3", `{}`)
	defer func() { _ = conn.Close() }()

	srv.Publish(spec.EventStatusChanged, spec.StatusReport{
		State:     spec.StateError,
		LastError: "dial failed 192.0.2.10:443",
	})
	ev := readAgentEvent(t, conn)
	if strings.Contains(string(ev.Data), "192.0.2.10") {
		t.Fatalf("address leaked into status_changed: %s", ev.Data)
	}
	if !strings.Contains(string(ev.Data), "error details redacted") {
		t.Fatalf("expected redacted last_error, got %s", ev.Data)
	}
}

func TestSubscriberQueueIsBoundedAndCountsDrops(t *testing.T) {
	sub := newSubscriber("q", nil, 2)
	for i := 0; i < 5; i++ {
		sub.push(spec.EventWarning, []byte(`{}`))
		sub.push(spec.EventStatusChanged, []byte(`{}`))
	}
	if len(sub.queue) != 2 {
		t.Fatalf("queue must stay bounded at 2, has %d", len(sub.queue))
	}
	// Ten pushes into two slots drop eight; the survivors are the last pair.
	first, dropped, ok := sub.pop()
	if !ok || first.typ != spec.EventWarning || dropped != 8 {
		t.Fatalf("first pop = %+v dropped %d ok %v; want warning with 8 dropped", first, dropped, ok)
	}
	second, dropped, ok := sub.pop()
	if !ok || second.typ != spec.EventStatusChanged || dropped != 0 {
		t.Fatalf("second pop = %+v dropped %d ok %v; drop count must reset after delivery", second, dropped, ok)
	}
	if _, _, ok := sub.pop(); ok {
		t.Fatal("queue must be empty")
	}
}

func TestPublishNeverBlocksOnSlowClient(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		EventQueueSize:    4,
		HeartbeatInterval: time.Hour,
	})
	// The client never reads after the initial response.
	conn, resp := subscribe(t, ln, "slow", `{}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10000; i++ {
			srv.Publish(spec.EventStatusChanged, spec.StatusReport{State: spec.StateConnecting})
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Publish blocked on a client that does not read")
	}
}

func TestEventsHeartbeatIsSent(t *testing.T) {
	_, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: 20 * time.Millisecond,
	})
	conn, resp := subscribe(t, ln, "hb", `{"types":["heartbeat"]}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}
	ev := readAgentEvent(t, conn)
	if ev.Event != spec.EventHeartbeat || ev.Seq != 1 {
		t.Fatalf("expected heartbeat seq 1, got %+v", ev)
	}
}

func TestEventsIdleSubscriptionSurvivesFrameTimeout(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		FrameTimeout:      100 * time.Millisecond,
		HeartbeatInterval: time.Hour,
	})
	conn, resp := subscribe(t, ln, "idle", `{}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}
	// Several frame timeouts pass with no traffic.
	time.Sleep(350 * time.Millisecond)

	srv.Publish(spec.EventStatusChanged, spec.StatusReport{State: spec.StateConnected, Running: true})
	if ev := readAgentEvent(t, conn); ev.Event != spec.EventStatusChanged {
		t.Fatalf("idle subscription delivered %+v", ev)
	}
}

func TestEventsEndOnClientDisconnect(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: time.Hour,
	})
	conn, resp := subscribe(t, ln, "gone", `{}`)
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}
	if n := countSubs(srv); n != 1 {
		t.Fatalf("expected 1 subscription, got %d", n)
	}
	_ = conn.Close()
	waitFor(t, func() bool { return countSubs(srv) == 0 }, "subscription to end after disconnect")
}

func TestEventsStreamCapIsEnforced(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		MaxEventStreams:   1,
		HeartbeatInterval: time.Hour,
	})
	first, r1 := subscribe(t, ln, "s1", `{}`)
	defer func() { _ = first.Close() }()
	if !r1.OK {
		t.Fatalf("first subscription refused: %+v", r1.Error)
	}

	second, r2 := subscribe(t, ln, "s2", `{}`)
	defer func() { _ = second.Close() }()
	if r2.OK || r2.Error == nil || r2.Error.Code != spec.ErrBusy || !r2.Error.Retryable {
		t.Fatalf("second subscription must be refused as busy, got %+v", r2)
	}
	// The refused connection stays usable for ordinary commands.
	if r, _ := exchange(t, second, `{"v":1,"id":"st","cmd":"status"}`); !r.OK {
		t.Fatalf("status after refused subscription failed: %+v", r.Error)
	}
	if n := countSubs(srv); n != 1 {
		t.Fatalf("expected 1 subscription, got %d", n)
	}
}

func TestEventsInvalidTypeFilterIsRejected(t *testing.T) {
	_, ln := startTestServer(t, Config{Auth: AuthPolicy{AllowedGIDs: []uint32{1000}}})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	resp, _ := exchange(t, conn, `{"v":1,"id":"bad","cmd":"events","params":{"types":["nope"]}}`)
	if resp.OK || resp.Error == nil || resp.Error.Code != spec.ErrInvalidRequest {
		t.Fatalf("expected invalid_request, got %+v", resp)
	}
}

func TestEventsCloseIsBounded(t *testing.T) {
	srv, ln := startTestServer(t, Config{
		Auth:              AuthPolicy{AllowedGIDs: []uint32{1000}},
		HeartbeatInterval: time.Hour,
	})
	conn, resp := subscribe(t, ln, "close", `{}`)
	defer func() { _ = conn.Close() }()
	if !resp.OK {
		t.Fatalf("events subscription refused: %+v", resp.Error)
	}
	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > closeGrace+500*time.Millisecond {
		t.Fatalf("Close took %v with an active subscription", elapsed)
	}
	if n := countSubs(srv); n != 0 {
		t.Fatalf("subscriptions remain after Close: %d", n)
	}
}

func countSubs(s *Server) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
