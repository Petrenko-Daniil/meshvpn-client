package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParseLAN(t *testing.T) {
	if p, err := parseLAN("off", "mvtun0"); err != nil || p != nil {
		t.Fatalf("off: %v %v", p, err)
	}
	p, err := parseLAN("192.168.1.36/24, 10.1.0.0/16", "mvtun0")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.1.0.0/16")}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %v", p)
	}
	if _, err := parseLAN("lan", "mvtun0"); err == nil {
		t.Fatal("bad value accepted")
	}
	for _, pr := range interfacePrefixes("lo") {
		if pr.Addr().IsLoopback() {
			t.Fatalf("loopback listed: %v", pr)
		}
	}
}
