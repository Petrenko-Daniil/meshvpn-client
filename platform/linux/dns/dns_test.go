//go:build linux && !android

package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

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

func TestConfigureRevertsOnPartialFailure(t *testing.T) {
	stepErr := &sysexec.ExitError{Cmd: "resolvectl domain", Code: 1, Stderr: "failed"}
	revErr := &sysexec.ExitError{Cmd: "resolvectl revert", Code: 1, Stderr: "busy"}

	// Failure after the first command reverts the link.
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if len(c.Args) > 0 && c.Args[0] == "domain" {
			return "", stepErr
		}
		return "", nil
	}}
	m, err := Setup(context.Background(), f, "mvtun0", servers)
	if m != ModeBlockOnly || !errors.Is(err, stepErr) {
		t.Fatalf("mode=%v err=%v, want block-only and %v", m, err, stepErr)
	}
	want := []string{
		"resolvectl --no-pager status",
		"resolvectl dns mvtun0 198.51.100.53 2001:db8::53",
		"resolvectl domain mvtun0 ~.",
		"resolvectl revert mvtun0",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	// If revert also fails, both errors are surfaced.
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if len(c.Args) > 0 && c.Args[0] == "domain" {
			return "", stepErr
		}
		if len(c.Args) > 0 && c.Args[0] == "revert" {
			return "", revErr
		}
		return "", nil
	}}
	err = (Resolved{Runner: f}).Configure(context.Background(), "mvtun0", servers)
	if !errors.Is(err, stepErr) || !errors.Is(err, revErr) {
		t.Fatalf("want joined step+revert error, got %v", err)
	}

	// Failure on the first command does not call revert.
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if len(c.Args) > 0 && c.Args[0] == "dns" {
			return "", stepErr
		}
		return "", nil
	}}
	err = (Resolved{Runner: f}).Configure(context.Background(), "mvtun0", servers)
	if !errors.Is(err, stepErr) {
		t.Fatalf("want %v, got %v", stepErr, err)
	}
	if strings.Contains(strings.Join(f.Lines(), "\n"), "revert") {
		t.Fatalf("unexpected revert on first-step failure: %v", f.Lines())
	}
}

func TestSetupSurfacesContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &sysexec.Fake{}
	m, err := Setup(ctx, f, "mvtun0", servers)
	if m != ModeBlockOnly || !errors.Is(err, context.Canceled) {
		t.Fatalf("mode=%v err=%v, want block-only and context.Canceled", m, err)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("ran commands with canceled context: %v", f.Lines())
	}
}

func TestSetupInvalidInputDoesNotProbe(t *testing.T) {
	f := &sysexec.Fake{}
	if _, err := Setup(context.Background(), f, "bad link", servers); err == nil {
		t.Fatal("want error for invalid link")
	}
	if len(f.Calls) != 0 {
		t.Fatalf("probed resolved on invalid input: %v", f.Lines())
	}
}

type ctxFakeRunner struct {
	calls   []sysexec.Call
	respond func(ctx context.Context, c sysexec.Call) (string, error)
}

func (r *ctxFakeRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	c := sysexec.Call{Name: name, Args: append([]string(nil), args...), Stdin: stdin}
	r.calls = append(r.calls, c)
	if r.respond != nil {
		return r.respond(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", nil
}

func (r *ctxFakeRunner) lines() []string {
	out := make([]string, len(r.calls))
	for i, c := range r.calls {
		out[i] = c.String()
	}
	return out
}

func TestConfigureRevertSurvivesCancel(t *testing.T) {
	type ctxKey struct{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "keep"))
	defer cancel()

	var revertSawLiveCtx, revertSawDeadline, revertSawVal bool
	f := &ctxFakeRunner{}
	f.respond = func(callCtx context.Context, c sysexec.Call) (string, error) {
		if len(c.Args) > 0 && c.Args[0] == "domain" {
			cancel()
			return "", callCtx.Err()
		}
		if len(c.Args) > 0 && c.Args[0] == "revert" {
			revertSawLiveCtx = callCtx.Err() == nil
			d, ok := callCtx.Deadline()
			revertSawDeadline = ok && time.Until(d) > 0 && time.Until(d) <= rollbackTimeout
			revertSawVal = callCtx.Value(ctxKey{}) == "keep"
		}
		if err := callCtx.Err(); err != nil {
			return "", err
		}
		return "", nil
	}

	err := (Resolved{Runner: f}).Configure(ctx, "mvtun0", servers)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if !revertSawLiveCtx || !revertSawDeadline || !revertSawVal {
		t.Fatalf("revert ctx live=%v deadline=%v val=%v", revertSawLiveCtx, revertSawDeadline, revertSawVal)
	}
	want := []string{
		"resolvectl dns mvtun0 198.51.100.53 2001:db8::53",
		"resolvectl domain mvtun0 ~.",
		"resolvectl revert mvtun0",
	}
	if got := strings.Join(f.lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}
