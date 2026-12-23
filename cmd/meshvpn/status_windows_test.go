//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestIsStatusRetryable(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"sharing violation", &os.PathError{Op: "open", Path: "status.json", Err: windows.ERROR_SHARING_VIOLATION}, true},
		{"access denied", &os.PathError{Op: "open", Path: "status.json", Err: windows.ERROR_ACCESS_DENIED}, true},
		{"link sharing violation", &os.LinkError{Op: "rename", Old: "a", New: "b", Err: windows.ERROR_SHARING_VIOLATION}, true},
		{"file not found", &os.PathError{Op: "open", Path: "status.json", Err: windows.ERROR_FILE_NOT_FOUND}, false},
		{"other error", errors.New("boom"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStatusRetryable(tc.err); got != tc.want {
				t.Fatalf("isStatusRetryable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestStatusConcurrentReadWrite(t *testing.T) {
	dir := t.TempDir()
	path := statusFilePath(dir)
	payload, err := json.Marshal(statusReport{
		State:   statusConnected,
		PID:     os.Getpid(),
		Running: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStatusAtomic(path, payload); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	writeErr := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				if err := writeStatusAtomic(path, payload); err != nil {
					select {
					case writeErr <- err:
					default:
					}
					return
				}
			}
		}
	}()

	now := time.Now().UTC()
	var readErr error
	for i := 0; i < 200; i++ {
		rep, err := readStatus(dir, now, func(int) bool { return true })
		if err != nil {
			readErr = err
			break
		}
		if rep.State != statusConnected || !rep.Running {
			readErr = errors.New("unexpected status state during concurrent write: " + rep.State)
			break
		}
	}
	close(done)
	wg.Wait()

	if readErr != nil {
		t.Fatalf("readStatus failed during concurrent writes: %v", readErr)
	}
	select {
	case err := <-writeErr:
		t.Fatalf("writeStatusAtomic failed during concurrent reads: %v", err)
	default:
	}
}
