//go:build linux && !android

package routes

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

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

func TestApplyRollbackOnIPv4Failure(t *testing.T) {
	ctx := context.Background()
	permErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Operation not permitted\n"}
	rbErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Permission denied\n"}

	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip -4 -batch -" {
			return "", permErr
		}
		return "", nil
	}}
	err := (Routes{Runner: f}).Apply(ctx, Config{TUN: "mvtun0", Mark: 7})
	if !errors.Is(err, permErr) {
		t.Fatalf("want apply error %v, got %v", permErr, err)
	}
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"ip -4 -force -batch -",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	calls := 0
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		calls++
		switch c.String() {
		case "ip -4 -batch -":
			return "", permErr
		case "ip -4 -force -batch -":
			if calls > 2 {
				return "", rbErr
			}
		}
		return "", nil
	}}
	err = (Routes{Runner: f}).Apply(ctx, Config{TUN: "mvtun0", Mark: 7})
	if !errors.Is(err, permErr) || !errors.Is(err, rbErr) {
		t.Fatalf("want joined apply+rollback error, got %v", err)
	}
}

func TestApplyRollbackOnIPv6Failure(t *testing.T) {
	v6Err := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: File exists\n"}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip -6 -batch -" {
			return "", v6Err
		}
		return "", nil
	}}
	err := (Routes{Runner: f}).Apply(context.Background(), Config{TUN: "mvtun0", Mark: 7, IPv6: true})
	if !errors.Is(err, v6Err) {
		t.Fatalf("want ipv6 error %v, got %v", v6Err, err)
	}
	want := []string{
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
		"ip -4 -batch -",
		"ip -6 -batch -",
		"ip -4 -force -batch -",
		"ip -6 -force -batch -",
	}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
}

func TestApplySurfacesCleanupError(t *testing.T) {
	permErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Operation not permitted\n"}
	f := &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip -4 -force -batch -" {
			return "", permErr
		}
		return "", nil
	}}
	err := (Routes{Runner: f}).Apply(context.Background(), Config{TUN: "mvtun0", Mark: 7})
	if !errors.Is(err, permErr) {
		t.Fatalf("want cleanup error %v, got %v", permErr, err)
	}
	want := []string{"ip -4 -force -batch -", "ip -6 -force -batch -"}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("installed rules after failed cleanup:\n%s", got)
	}
}

func TestRemoveToleratesAbsentAndSurfacesErrors(t *testing.T) {
	for name, stderr := range map[string]string{
		"enoent_and_fib": "RTNETLINK answers: No such file or directory\n" +
			"Command failed -:1\n" +
			"Error: ipv4: FIB table does not exist.\n" +
			"Dump terminated\n" +
			"Command failed -:5\n",
		"esrch":            "RTNETLINK answers: No such process\nCommand failed -:1\n",
		"cannot_find_dev":  "Cannot find device \"mvtun0\"\nCommand failed -:5\n",
		"no_such_device":   "RTNETLINK answers: No such device\nCommand failed -:5\n",
		"rule_missing":     "Error: ipv4: Rule does not exist.\nCommand failed -:1\n",
		"nothing_to_flush": "Nothing to flush.\n",
	} {
		t.Run(name, func(t *testing.T) {
			absent := &sysexec.ExitError{Cmd: "ip", Code: 1, Stderr: stderr}
			f := &sysexec.Fake{Respond: func(sysexec.Call) (string, error) {
				return "", absent
			}}
			if err := (Routes{Runner: f}).Remove(context.Background(), Config{TUN: "mvtun0", Mark: 7}); err != nil {
				t.Fatalf("absent rules/table treated as error: %v", err)
			}
		})
	}

	// Mixed absent + real error must still be surfaced.
	mixed := &sysexec.ExitError{
		Cmd:    "ip",
		Code:   2,
		Stderr: "RTNETLINK answers: No such file or directory\nRTNETLINK answers: Operation not permitted\n",
	}
	f := &sysexec.Fake{Respond: func(sysexec.Call) (string, error) { return "", mixed }}
	if err := (Routes{Runner: f}).Remove(context.Background(), Config{TUN: "mvtun0", Mark: 7}); !errors.Is(err, mixed) {
		t.Fatalf("mixed error swallowed: %v", err)
	}

	// Real error on v4 must still run v6 cleanup and be surfaced.
	permErr := &sysexec.ExitError{Cmd: "ip", Code: 2, Stderr: "RTNETLINK answers: Operation not permitted\n"}
	f = &sysexec.Fake{Respond: func(c sysexec.Call) (string, error) {
		if c.String() == "ip -4 -force -batch -" {
			return "", permErr
		}
		return "", nil
	}}
	err := (Routes{Runner: f}).Remove(context.Background(), Config{TUN: "mvtun0", Mark: 7})
	if !errors.Is(err, permErr) {
		t.Fatalf("want error %v, got %v", permErr, err)
	}
	want := []string{"ip -4 -force -batch -", "ip -6 -force -batch -"}
	if got := strings.Join(f.Lines(), "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	// Empty-stderr ExitError must not be swallowed.
	emptyErr := &sysexec.ExitError{Cmd: "ip", Code: 1}
	f = &sysexec.Fake{Respond: func(sysexec.Call) (string, error) { return "", emptyErr }}
	if err := (Routes{Runner: f}).Remove(context.Background(), Config{TUN: "mvtun0", Mark: 7}); !errors.Is(err, emptyErr) {
		t.Fatalf("empty-stderr error swallowed: %v", err)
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

func TestApplyRollbackSurvivesCancel(t *testing.T) {
	type ctxKey struct{}
	cases := []struct {
		name      string
		failCmd   string
		ipv6      bool
		wantLines []string
		wantRB    int
	}{
		{
			name:    "ipv4",
			failCmd: "ip -4 -batch -",
			ipv6:    false,
			wantLines: []string{
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
				"ip -4 -batch -",
				"ip -4 -force -batch -",
			},
			wantRB: 1,
		},
		{
			name:    "ipv6",
			failCmd: "ip -6 -batch -",
			ipv6:    true,
			wantLines: []string{
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
				"ip -4 -batch -",
				"ip -6 -batch -",
				"ip -4 -force -batch -",
				"ip -6 -force -batch -",
			},
			wantRB: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "keep"))
			defer cancel()

			rbChecked := 0
			failed := false
			f := &ctxFakeRunner{}
			f.respond = func(callCtx context.Context, c sysexec.Call) (string, error) {
				if c.String() == tc.failCmd {
					failed = true
					cancel()
					return "", callCtx.Err()
				}
				if failed && strings.Contains(c.String(), "-force -batch -") {
					if callCtx.Err() != nil {
						return "", callCtx.Err()
					}
					d, ok := callCtx.Deadline()
					if !ok || time.Until(d) <= 0 || time.Until(d) > rollbackTimeout {
						t.Errorf("rollback ctx missing bounded deadline: ok=%v", ok)
					}
					if callCtx.Value(ctxKey{}) != "keep" {
						t.Errorf("rollback ctx lost parent value")
					}
					rbChecked++
				}
				if err := callCtx.Err(); err != nil {
					return "", err
				}
				return "", nil
			}

			err := (Routes{Runner: f}).Apply(ctx, Config{TUN: "mvtun0", Mark: 7, IPv6: tc.ipv6})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("want context.Canceled, got %v", err)
			}
			if rbChecked != tc.wantRB {
				t.Fatalf("rollback ran %d times with live ctx, want %d", rbChecked, tc.wantRB)
			}
			if got := strings.Join(f.lines(), "\n"); got != strings.Join(tc.wantLines, "\n") {
				t.Fatalf("calls:\n%s\nwant:\n%s", got, strings.Join(tc.wantLines, "\n"))
			}
		})
	}
}
