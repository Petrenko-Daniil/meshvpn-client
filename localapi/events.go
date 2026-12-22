package localapi

import (
	"encoding/json"
	"net"
	"sync"
	"time"

	spec "meshvpn.local/spec/localapi"
)

// heartbeatData is the encoded payload of a heartbeat event (ADR-0039 §7.5).
var heartbeatData = json.RawMessage(`{}`)

// queuedEvent is an encoded event waiting for delivery to one subscriber.
type queuedEvent struct {
	typ  string
	data json.RawMessage
}

// subscriber is one events subscription. Publish fills its bounded queue and
// the subscription's writer drains it; the publisher never waits for a client.
type subscriber struct {
	id       string
	filter   map[string]struct{} // nil admits every event type
	capacity int
	notify   chan struct{}

	mu      sync.Mutex
	queue   []queuedEvent
	dropped uint64 // events dropped since the last delivered frame
}

func newSubscriber(id string, types []string, capacity int) *subscriber {
	sub := &subscriber{
		id:       id,
		capacity: capacity,
		notify:   make(chan struct{}, 1),
	}
	if len(types) > 0 {
		sub.filter = make(map[string]struct{}, len(types))
		for _, t := range types {
			sub.filter[t] = struct{}{}
		}
	}
	return sub
}

func (sub *subscriber) wants(eventType string) bool {
	if sub.filter == nil {
		return true
	}
	_, ok := sub.filter[eventType]
	return ok
}

// push queues an event. When the queue is full the oldest queued event is
// dropped and counted, so a slow client never blocks the agent.
func (sub *subscriber) push(eventType string, data json.RawMessage) {
	if !sub.wants(eventType) {
		return
	}
	sub.mu.Lock()
	if len(sub.queue) >= sub.capacity {
		sub.queue[0] = queuedEvent{}
		sub.queue = sub.queue[1:]
		sub.dropped++
	}
	sub.queue = append(sub.queue, queuedEvent{typ: eventType, data: data})
	sub.mu.Unlock()
	select {
	case sub.notify <- struct{}{}:
	default:
	}
}

// pop removes the oldest queued event and returns the number of events
// dropped since the previous delivered frame, which it resets.
func (sub *subscriber) pop() (queuedEvent, uint64, bool) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if len(sub.queue) == 0 {
		return queuedEvent{}, 0, false
	}
	ev := sub.queue[0]
	sub.queue[0] = queuedEvent{}
	sub.queue = sub.queue[1:]
	dropped := sub.dropped
	sub.dropped = 0
	return ev, dropped, true
}

// addDropped carries n dropped events over to the next delivered frame.
func (sub *subscriber) addDropped(n uint64) {
	sub.mu.Lock()
	sub.dropped += n
	sub.mu.Unlock()
}

// Publish offers an event to every events subscription whose filter admits
// eventType. It never blocks on a client. A StatusReport payload is sanitized
// first (ADR-0039 §7.2, §10); every frame is audited again when it is written.
func (s *Server) Publish(eventType string, data any) {
	if !spec.IsValidEventType(eventType) {
		return
	}
	if rep, ok := data.(spec.StatusReport); ok {
		data = SanitizeStatusReport(rep)
	}
	raw, err := json.Marshal(data)
	if err != nil || len(raw) == 0 || raw[0] != '{' {
		s.log.Warn("localapi: event payload is not a JSON object; dropped", "type", eventType)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	for sub := range s.subs {
		sub.push(eventType, raw)
	}
}

// subscribe registers a new events subscription for req, or returns the error
// response that refuses it. Connection-level authorization and the per-UID
// connection caps already apply to the connection that carries it.
func (s *Server) subscribe(req spec.Request) (*subscriber, *spec.Response) {
	var types []string
	if p, ok := req.Decoded.(*spec.EventsParams); ok && p != nil {
		types = p.Types
	}
	sub := newSubscriber(req.ID, types, s.queueSize)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		r := errorResponse(req.ID, spec.ErrInternalError, "internal error", nil)
		return nil, &r
	}
	if len(s.subs) >= s.maxStreams {
		r := errorResponse(req.ID, spec.ErrBusy, "too many event subscriptions", nil)
		return nil, &r
	}
	s.subs[sub] = struct{}{}
	return sub, nil
}

func (s *Server) unsubscribe(sub *subscriber) {
	s.mu.Lock()
	delete(s.subs, sub)
	s.mu.Unlock()
}

// serveEvents sends the subscription's initial response and then streams
// queued events and heartbeats until the peer disconnects, sends data, the
// write deadline expires on one frame, or the server closes.
func (s *Server) serveEvents(conn net.Conn, sub *subscriber) {
	defer s.unsubscribe(sub)

	// Taking the status after registration means no change made in between is lost.
	res, err := json.Marshal(spec.EventsResult{Subscribed: true, Status: SanitizeStatusReport(s.statusFn())})
	if err != nil {
		return
	}
	initial := spec.Response{V: spec.ProtocolVersion, ID: sub.id, OK: true, Result: res}
	body, err := json.Marshal(initial)
	if err != nil {
		return
	}
	if err := spec.AuditAgentMessage(body); err != nil {
		s.log.Warn("localapi: events response failed audit", "err", err.Error())
		return
	}
	if err := s.writeBody(conn, body); err != nil {
		return
	}

	// The read deadline of the request loop must not end an idle stream.
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}
	// Clients send nothing after subscribing; any data or EOF ends the stream.
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()

	var tick <-chan time.Time
	if s.heartbeat > 0 {
		ticker := time.NewTicker(s.heartbeat)
		defer ticker.Stop()
		tick = ticker.C
	}

	var seq uint64
	for {
		for {
			ev, dropped, ok := sub.pop()
			if !ok {
				break
			}
			written, err := s.writeEvent(conn, sub.id, seq+1, ev, dropped)
			if err != nil {
				return
			}
			if written {
				seq++
			} else {
				// The event and the drops it carried are reported on the next frame.
				sub.addDropped(dropped + 1)
			}
		}
		select {
		case <-s.ctx.Done():
			return
		case <-peerDone:
			return
		case <-sub.notify:
		case <-tick:
			sub.push(spec.EventHeartbeat, heartbeatData)
		}
	}
}

// writeEvent frames and audits one event. It reports written == false, with no
// error, when the audit rejects the frame; the caller counts that as dropped.
func (s *Server) writeEvent(conn net.Conn, id string, seq uint64, ev queuedEvent, dropped uint64) (bool, error) {
	body, err := json.Marshal(spec.EventFrame{
		V:       spec.ProtocolVersion,
		ID:      id,
		Event:   ev.typ,
		Seq:     seq,
		TS:      time.Now().UTC().Format(time.RFC3339),
		Dropped: dropped,
		Data:    ev.data,
	})
	if err == nil {
		err = spec.AuditAgentMessage(body)
	}
	if err != nil {
		s.log.Warn("localapi: outgoing event failed audit; dropped", "event", ev.typ, "err", err.Error())
		return false, nil
	}
	if err := s.writeBody(conn, body); err != nil {
		return false, err
	}
	return true, nil
}
