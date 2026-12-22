//go:build windows

package service

import (
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Compile-time checks for the SCM entry points (never invoked in tests).
var (
	_ func(Config) error                              = Install
	_ func(string, time.Duration) error               = Uninstall
	_ func(string, time.Duration) error               = Start
	_ func(string, time.Duration) error               = Stop
	_ func(string, func(<-chan struct{}) error) error = Run
	_ func(string) error                              = EnsureDir
	_ func(string) error                              = EnsurePrivateDir
	_ func(string) (*os.File, error)                  = CreatePrivateFile
	_ func(string) (*os.File, error)                  = OpenPrivateFile
)

func TestMgrRecoveryActions(t *testing.T) {
	got, err := mgrRecoveryActions(DefaultRecoveryPolicy())
	if err != nil {
		t.Fatalf("mgrRecoveryActions(default): %v", err)
	}
	if len(got) != DefaultRestartAttempts {
		t.Fatalf("len = %d, want %d", len(got), DefaultRestartAttempts)
	}
	for i, a := range got {
		if a.Type != mgr.ServiceRestart || a.Delay != 5*time.Second {
			t.Errorf("action[%d] = %+v, want ServiceRestart after 5s", i, a)
		}
	}
	for name, p := range map[string]RecoveryPolicy{
		"empty":    {},
		"unknown":  {Actions: []RecoveryAction{{Kind: 99, Delay: time.Second}}},
		"negative": {Actions: []RecoveryAction{{Kind: RecoveryRestart, Delay: -time.Second}}},
	} {
		if _, err := mgrRecoveryActions(p); err == nil {
			t.Errorf("%s policy accepted", name)
		}
	}
}

func TestHandlerExecute(t *testing.T) {
	t.Run("failure triggers recovery exit code", func(t *testing.T) {
		h := &handler{run: func(<-chan struct{}) error { return errors.New("boom") }}
		req := make(chan svc.ChangeRequest)
		status := make(chan svc.Status, 4)
		svcSpecific, code := h.Execute(nil, req, status)
		if !svcSpecific || code != 1 {
			t.Fatalf("got (%v, %d), want (true, 1)", svcSpecific, code)
		}
		if st := <-status; st.State != svc.StartPending {
			t.Fatalf("first state = %v, want StartPending", st.State)
		}
		if st := <-status; st.State != svc.Running || st.Accepts != (svc.AcceptStop|svc.AcceptShutdown) {
			t.Fatalf("second status = %+v, want Running accepting Stop|Shutdown", st)
		}
	})

	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		t.Run(cmdName(cmd), func(t *testing.T) {
			stopped := make(chan struct{})
			h := &handler{run: func(stop <-chan struct{}) error {
				<-stop
				close(stopped)
				return nil
			}}
			req := make(chan svc.ChangeRequest, 2)
			status := make(chan svc.Status, 8)
			done := make(chan struct {
				spec bool
				code uint32
			}, 1)
			go func() {
				spec, code := h.Execute(nil, req, status)
				done <- struct {
					spec bool
					code uint32
				}{spec, code}
			}()
			if st := <-status; st.State != svc.StartPending {
				t.Fatalf("first state = %v, want StartPending", st.State)
			}
			if st := <-status; st.State != svc.Running {
				t.Fatalf("second state = %v, want Running", st.State)
			}
			cur := svc.Status{State: svc.Running}
			req <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: cur}
			if st := <-status; st != cur {
				t.Fatalf("interrogate echoed %+v, want %+v", st, cur)
			}
			req <- svc.ChangeRequest{Cmd: cmd}
			if st := <-status; st.State != svc.StopPending {
				t.Fatalf("stop state = %v, want StopPending", st.State)
			}
			<-stopped
			res := <-done
			if res.spec || res.code != 0 {
				t.Fatalf("clean stop returned (%v, %d), want (false, 0)", res.spec, res.code)
			}
		})
	}
}

func cmdName(c svc.Cmd) string {
	switch c {
	case svc.Stop:
		return "stop"
	case svc.Shutdown:
		return "shutdown"
	default:
		return "other"
	}
}
