package dns

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/client/platform/linux/sysexec"
)

var servers = []netip.Addr{netip.MustParseAddr("198.51.100.53"), netip.MustParseAddr("2001:db8::53")}

func TestSetupResolved(t *testing.T) {
	f := &sysexec.Fake{}
	m, err := Setup(context.Background(), f, "mvtun0", servers)
	if err != nil || m != ModeResolved {
		t.Fatalf("mode=%v err=%v", m, err)
	}
	want := []string{
		"resolvectl --no-pager status",
		"resolvectl dns mvtun0 198.51.100.53 2001:db8::53",
		"resolvectl domain mvtun0 ~.",
		"resolvectl default-route mvtun0 yes",
		"resolvectl llmnr mvtun0 no",
		"resolvectl mdns mvtun0 no",
		"resolvectl dnsovertls mvtun0 no",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", got)
	}
}

func TestSetupWithoutResolved(t *testing.T) {
	f := &sysexec.Fake{Respond: func(sysexec.Call) (string, error) {
		return "", &sysexec.ExitError{Cmd: "resolvectl", Code: 1}
	}}
	m, err := Setup(context.Background(), f, "mvtun0", servers)
	if err != nil || m != ModeBlockOnly {
		t.Fatalf("mode=%v err=%v", m, err)
	}
	if len(f.Calls) != 1 {
		t.Fatalf("touched the system without resolved: %v", f.Lines())
	}
}

func TestCommandsRejects(t *testing.T) {
	if _, err := Commands("bad link", servers); err == nil {
		t.Error("bad link accepted")
	}
	if _, err := Commands("mvtun0", nil); err == nil {
		t.Error("no servers accepted")
	}
}
