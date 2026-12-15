package routes

import (
	"context"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/sysexec"
)

func TestRender(t *testing.T) {
	v4, v6, err := Render(Config{TUN: "mvtun0", Mark: 0x4d56})
	if err != nil {
		t.Fatal(err)
	}
	want := "route replace default dev mvtun0 table 19798\n" +
		"rule add table main suppress_prefixlength 0 priority 19797\n" +
		"rule add not fwmark 0x4d56 table 19798 priority 19798\n"
	if v4 != want {
		t.Fatalf("v4:\n%s\nwant:\n%s", v4, want)
	}
	if v6 != "" {
		t.Fatalf("v6 routed without IPv6: %q", v6)
	}
	v4, _, err = Render(Config{TUN: "mvtun0", Mark: 0x4d56, DirectMark: 0x4d57})
	if err != nil {
		t.Fatal(err)
	}
	want = "route replace default dev mvtun0 table 19798\n" +
		"rule add fwmark 0x4d57 table main priority 19796\n" +
		"rule add table main suppress_prefixlength 0 priority 19797\n" +
		"rule add not fwmark 0x4d56 table 19798 priority 19798\n"
	if v4 != want {
		t.Fatalf("geo v4:\n%s\nwant:\n%s", v4, want)
	}
	v4, _, err = Render(Config{TUN: "mvtun0", Mark: 0x4d56, DirectMark: 0x4d57, MonitorMark: 0x4d58})
	if err != nil {
		t.Fatal(err)
	}
	want = "route replace default dev mvtun0 table 19798\n" +
		"rule add fwmark 0x4d58 table main priority 19795\n" +
		"rule add fwmark 0x4d57 table main priority 19796\n" +
		"rule add table main suppress_prefixlength 0 priority 19797\n" +
		"rule add not fwmark 0x4d56 table 19798 priority 19798\n"
	if v4 != want {
		t.Fatalf("monitor v4:\n%s\nwant:\n%s", v4, want)
	}
	_, v6, _ = Render(Config{TUN: "mvtun0", Mark: 1, IPv6: true})
	if !strings.Contains(v6, "default dev mvtun0") {
		t.Fatalf("v6: %q", v6)
	}
}

func TestRenderRejects(t *testing.T) {
	for i, c := range []Config{
		{TUN: "mvtun0"},
		{TUN: "bad name", Mark: 1},
		{TUN: "t0", Mark: 1, Table: 254},
		{TUN: "t0", Mark: 1, Priority: 40000},
		{TUN: "t0", Mark: 1, Priority: 2},
		{TUN: "t0", Mark: 1, DirectMark: 1},
		{TUN: "t0", Mark: 1, MonitorMark: 1},
		{TUN: "t0", Mark: 1, DirectMark: 2, MonitorMark: 2},
		{TUN: "t0", Mark: 1, Priority: 3},
	} {
		if _, _, err := Render(c); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestApplyRemove(t *testing.T) {
	f := &sysexec.Fake{}
	r := Routes{Runner: f}
	if err := r.Apply(context.Background(), Config{TUN: "mvtun0", Mark: 7, IPv6: true}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"ip -6 -batch -",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", got)
	}
	if !strings.Contains(f.Calls[0].Stdin, "rule del priority 19798") || !strings.Contains(f.Calls[0].Stdin, "rule del priority 19795") {
		t.Fatalf("remove script: %q", f.Calls[0].Stdin)
	}
}
