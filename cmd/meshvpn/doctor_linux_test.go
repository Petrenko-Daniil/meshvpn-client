//go:build linux && !android

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "tun" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func TestDoctorLinuxCapEffAndTUNAndTools(t *testing.T) {
	capEff, err := parseCapEff("Name:\tmeshvpn\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n")
	if err != nil {
		t.Fatal(err)
	}
	if capEff&(1<<capNetAdminBit) == 0 {
		t.Fatalf("expected CAP_NET_ADMIN bit set in %#x", capEff)
	}

	charDev := func() (os.FileInfo, error) {
		return fakeFileInfo{mode: os.ModeDevice | os.ModeCharDevice}, nil
	}
	// Root + /dev/net/tun
	c := checkLinuxTUNAndPrivileges(func() int { return 0 }, nil, charDev)
	if c.Status != doctorOK {
		t.Fatalf("expected ok for root+tun, got %+v", c)
	}
	// Non-root with CAP_NET_ADMIN + /dev/net/tun
	c = checkLinuxTUNAndPrivileges(func() int { return 1000 }, func() (uint64, error) { return 1 << capNetAdminBit, nil }, charDev)
	if c.Status != doctorOK || !strings.Contains(c.Detail, "CAP_NET_ADMIN") {
		t.Fatalf("expected ok for CAP_NET_ADMIN+tun, got %+v", c)
	}
	// Non-root without cap, missing /dev/net/tun
	c = checkLinuxTUNAndPrivileges(
		func() int { return 1000 },
		func() (uint64, error) { return 0, nil },
		func() (os.FileInfo, error) { return nil, os.ErrNotExist },
	)
	if c.Status != doctorFail || c.Hint == "" || !strings.Contains(c.Detail, "CAP_NET_ADMIN") || !strings.Contains(c.Detail, "/dev/net/tun") {
		t.Fatalf("expected combined fail, got %+v", c)
	}

	// Tools present
	tc := checkLinuxTools(func(name string) (string, error) { return "/usr/sbin/" + name, nil })
	if tc.Status != doctorOK {
		t.Fatalf("expected tools ok, got %+v", tc)
	}
	// nft missing
	tc = checkLinuxTools(func(name string) (string, error) {
		if name == "nft" {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + name, nil
	})
	if tc.Status != doctorFail || tc.Hint == "" || !strings.Contains(tc.Detail, "nft") {
		t.Fatalf("expected nft fail, got %+v", tc)
	}
}
