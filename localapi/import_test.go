package localapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	spec "meshvpn.local/spec/localapi"
)

const importSecret = "SECRET-INVITE-TOKEN"

type fakeImporter struct {
	mu    sync.Mutex
	err   error
	got   []spec.ImportParams
	block bool // wait for ctx to end
}

func (f *fakeImporter) Import(ctx context.Context, p *spec.ImportParams) (spec.ImportResult, error) {
	f.mu.Lock()
	f.got = append(f.got, *p)
	err, block := f.err, f.block
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return spec.ImportResult{}, ErrTimeout
	}
	return spec.ImportResult{Kind: p.Kind, Result: spec.ImportResultUpdated, BundleSeq: 7}, err
}

func (f *fakeImporter) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func inviteRequest(replace bool) string {
	return fmt.Sprintf(`{"v":1,"id":"i1","cmd":"import","params":{"kind":"invite","payload":"meshvpn-invite:%s","replace":%v}}`,
		importSecret, replace)
}

func bundleRequest(n int) string {
	return fmt.Sprintf(`{"v":1,"id":"b1","cmd":"import","params":{"kind":"bundle","payload":"%s"}}`,
		base64.StdEncoding.EncodeToString(make([]byte, n)))
}

func TestServerImport(t *testing.T) {
	imp := &fakeImporter{}
	_, ln := startTestServer(t, Config{Auth: AuthPolicy{AllowedGIDs: []uint32{1000}}, Import: imp})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()

	r, _ := exchange(t, conn, inviteRequest(false))
	if !r.OK {
		t.Fatalf("import: %+v", r.Error)
	}
	res, err := spec.DecodeImportResult(r.Result)
	if err != nil || res.BundleSeq != 7 || res.Kind != spec.ImportKindInvite {
		t.Fatalf("result %+v, err %v", res, err)
	}

	r, _ = exchange(t, conn, inviteRequest(true))
	if r.OK || r.Error.Code != spec.ErrUnauthorized || imp.calls() != 1 {
		t.Fatalf("replace must be refused before the importer: %+v, calls %d", r.Error, imp.calls())
	}

	// A bundle above the normal frame cap reaches the importer, twice in a
	// row, and the connection stays usable.
	for range 2 {
		r, _ = exchange(t, conn, bundleRequest(1<<20))
		if !r.OK {
			t.Fatalf("large bundle: %+v", r.Error)
		}
	}
	if got := len(imp.got[len(imp.got)-1].DecodedBundle); got != 1<<20 {
		t.Fatalf("decoded bundle %d bytes", got)
	}

	// The cap stays for everything else.
	r, _ = exchange(t, conn, `{"v":1,"id":"s1","cmd":"status"`+strings.Repeat(" ", 200<<10)+`}`)
	if r.OK || r.Error.Code != spec.ErrPayloadTooLarge {
		t.Fatalf("large status: %+v", r)
	}
}

func TestServerImportErrorsLeakNothing(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{ErrBusy, spec.ErrBusy},
		{ErrNotEnrolled, spec.ErrNotEnrolled},
		{ErrAlreadyEnrolled, spec.ErrAlreadyEnrolled},
		{fmt.Errorf("%w: %s", ErrInvalidInput, importSecret), spec.ErrInvalidInput},
		{ErrStaleBundle, spec.ErrStaleBundle},
		{ErrTimeout, spec.ErrTimeout},
		{ErrUnsupported, spec.ErrUnsupported},
		{errors.New("GET https://example.invalid with " + importSecret), spec.ErrInternalError},
	} {
		logs := &syncBuffer{}
		_, ln := startTestServer(t, Config{
			Auth:   AuthPolicy{AllowedGIDs: []uint32{1000}},
			Import: &fakeImporter{err: tc.err},
			Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		})
		conn := ln.dial()
		r, raw := exchange(t, conn, inviteRequest(false))
		if r.OK || r.Error.Code != tc.code {
			t.Errorf("%v: %+v, want %s", tc.err, r.Error, tc.code)
		}
		if strings.Contains(string(raw), importSecret) || strings.Contains(logs.String(), importSecret) {
			t.Errorf("%s: secret leaked; reply %s log %s", tc.code, raw, logs.String())
		}
		_ = conn.Close()
	}
}

func TestServerImportLargeFrameNeedsImportRights(t *testing.T) {
	imp := &fakeImporter{}
	_, ln := startTestServer(t, Config{
		Auth:   AuthPolicy{AllowedGIDs: []uint32{1000}, RestrictControlToElevated: true},
		Import: imp,
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	r, _ := exchange(t, conn, inviteRequest(false))
	if r.OK || r.Error.Code != spec.ErrUnauthorized {
		t.Fatalf("%+v", r)
	}
	// The large body is not even read.
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	err := spec.WriteFrame(conn, []byte(bundleRequest(1<<20)), spec.MaxBundleRequestBytes)
	if err == nil {
		t.Fatal("large frame of a caller without import rights was read")
	}
	if imp.calls() != 0 {
		t.Fatal("importer called")
	}
}

func TestServerImportIsBounded(t *testing.T) {
	_, ln := startTestServer(t, Config{
		Auth:          AuthPolicy{AllowedGIDs: []uint32{1000}},
		Import:        &fakeImporter{block: true},
		ImportTimeout: 50 * time.Millisecond,
	})
	conn := ln.dial()
	defer func() { _ = conn.Close() }()
	r, _ := exchange(t, conn, inviteRequest(false))
	if r.OK || r.Error.Code != spec.ErrTimeout {
		t.Fatalf("%+v", r)
	}

	// Closing the server ends a running import.
	imp := &fakeImporter{block: true}
	srv, ln2 := startTestServer(t, Config{Auth: AuthPolicy{AllowedGIDs: []uint32{1000}}, Import: imp})
	c2 := ln2.dial()
	defer func() { _ = c2.Close() }()
	if err := spec.WriteFrame(c2, []byte(inviteRequest(false)), spec.DefaultMaxRequestBytes); err != nil {
		t.Fatal(err)
	}
	for imp.calls() == 0 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	_ = srv.Close()
	if d := time.Since(start); d >= closeGrace {
		t.Fatalf("Close waited %v for the import", d)
	}
}
