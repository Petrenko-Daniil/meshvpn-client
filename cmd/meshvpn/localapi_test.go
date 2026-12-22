package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

func TestStatusReportToLocalAPIOmitsUnsetTimestamps(t *testing.T) {
	rep := statusReport{
		State:   statusStopped,
		Running: false,
	}
	wire := rep.toLocalAPI()
	if wire.StartedAt != nil || wire.UpdatedAt != nil || wire.BundleSoftExpiryAt != nil {
		t.Fatalf("expected nil timestamps for zero time, got %+v", wire)
	}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{"started_at", "updated_at", "bundle_soft_expiry_at"} {
		if strings.Contains(string(b), key) {
			t.Fatalf("unset timestamp %q must be omitted: %s", key, b)
		}
	}
	if _, err := spec.DecodeStatusReport(b); err != nil {
		t.Fatalf("DecodeStatusReport(%s): %v", b, err)
	}
	env, err := json.Marshal(spec.Response{
		V:      spec.ProtocolVersion,
		ID:     "st-1",
		OK:     true,
		Result: b,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.AuditAgentMessage(env); err != nil {
		t.Fatalf("AuditAgentMessage(%s): %v", env, err)
	}
}

func TestStatusWriterSnapshot(t *testing.T) {
	start := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	now := start.Add(42 * time.Second)
	exp := start.Add(10 * time.Second)
	sw := &statusWriter{
		now: func() time.Time { return now },
		rep: statusReport{
			State:              statusConnected,
			Mode:               "tun",
			PID:                555,
			Running:            true,
			StartedAt:          start,
			UpdatedAt:          start,
			Server:             "entry-1",
			Transport:          "vless-reality",
			BundleSeq:          7,
			BundleSoftExpiryAt: exp,
		},
	}
	wire := sw.snapshot().toLocalAPI()
	if wire.UptimeSeconds != 42 {
		t.Fatalf("uptime = %d, want 42", wire.UptimeSeconds)
	}
	if !wire.BundleSoftExpired || wire.Warning != softExpiryWarning {
		t.Fatalf("expected soft expiry warning, got expired=%v warning=%q", wire.BundleSoftExpired, wire.Warning)
	}
	if wire.StartedAt == nil || *wire.StartedAt != "2026-12-23T01:00:00Z" {
		t.Fatalf("unexpected started_at: %v", wire.StartedAt)
	}
	if wire.BundleSoftExpiryAt == nil || *wire.BundleSoftExpiryAt != "2026-12-23T01:00:10Z" {
		t.Fatalf("unexpected bundle_soft_expiry_at: %v", wire.BundleSoftExpiryAt)
	}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spec.DecodeStatusReport(b); err != nil {
		t.Fatalf("DecodeStatusReport: %v", err)
	}
	env, err := json.Marshal(spec.Response{
		V:      spec.ProtocolVersion,
		ID:     "st-2",
		OK:     true,
		Result: b,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.AuditAgentMessage(env); err != nil {
		t.Fatalf("AuditAgentMessage: %v", err)
	}

	var nilSW *statusWriter
	if got := nilSW.snapshot().toLocalAPI(); got.State != spec.StateStopped || got.Running {
		t.Fatalf("unexpected nil snapshot: %+v", got)
	}
}

func TestLocalAPIErrorDropsRawDetail(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"path e1@ex:2 failed: dial-failed": "path e1@ex:2 failed: dial-failed",
		"bundle seq 7 grants this device no entry":           "bundle seq 7 grants this device no entry",
		geoReloadErrorPrefix + "open /srv/x/ru-cidr.txt: no": "geo-split reload failed; see the agent log",
		recoverErrorPrefix + "lookup vpn.example.com: fail":  "network recovery failed; see the agent log",
		"bundle update: Get authority.example.com refused":   "bundle update failed; see the agent log",
		"read /opt/state/bundle.cbor: denied":                "agent error; see the agent log",
		"path x failed: y\nvpn.example.com":                  "agent error; see the agent log",
	} {
		got := statusReport{State: statusError, LastError: in}.toLocalAPI().LastError
		if got != want {
			t.Errorf("last_error for %q = %q, want %q", in, got, want)
		}
	}
}
