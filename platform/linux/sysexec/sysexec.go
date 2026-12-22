// Package sysexec runs system tools (nft, ip, resolvectl) behind a small
// interface so that callers can be unit-tested with a fake.
package sysexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// Runner runs a command with optional stdin and returns its stdout.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

// ExitError is returned when the command ran but exited non-zero.
type ExitError struct {
	Cmd    string
	Code   int
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s: exit %d: %s", e.Cmd, e.Code, strings.TrimSpace(e.Stderr))
}

// Exec runs real binaries found in PATH.
type Exec struct{}

// Run implements Runner.
func (Exec) Run(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	// The command name is always one of a fixed set of tools chosen by the
	// callers in this module; arguments are rendered and validated by them.
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed tool names, validated args
	// Force C locale so callers matching tool stderr see stable English messages.
	cmd.Env = withCLocale(os.Environ())
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.String(), &ExitError{Cmd: name + " " + strings.Join(args, " "), Code: ee.ExitCode(), Stderr: stderr.String()}
		}
		return stdout.String(), fmt.Errorf("%s: %w", name, err)
	}
	return stdout.String(), nil
}

func withCLocale(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "LC_ALL=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C")
}

// Call is one recorded invocation of Fake.
type Call struct {
	Name  string
	Args  []string
	Stdin string
}

// String renders the call as a shell-like line (without stdin).
func (c Call) String() string {
	return strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
}

// Fake records calls and answers them with a programmable function.
type Fake struct {
	mu    sync.Mutex
	Calls []Call
	// Respond returns the output for a call; nil means success with no output.
	Respond func(c Call) (string, error)
}

// Run implements Runner.
func (f *Fake) Run(_ context.Context, stdin string, name string, args ...string) (string, error) {
	c := Call{Name: name, Args: append([]string(nil), args...), Stdin: stdin}
	f.mu.Lock()
	f.Calls = append(f.Calls, c)
	respond := f.Respond
	f.mu.Unlock()
	if respond == nil {
		return "", nil
	}
	return respond(c)
}

// Lines returns the recorded calls as strings.
func (f *Fake) Lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.Calls))
	for i, c := range f.Calls {
		out[i] = c.String()
	}
	return out
}
