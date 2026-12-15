package pathconf

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/core/path"
)

func file(outbounds ...string) *File {
	f := &File{Version: Version}
	for i, o := range outbounds {
		f.Paths = append(f.Paths, Entry{ID: path.PathID(string(rune('a' + i))), Entry: "n1", Outbound: json.RawMessage(o)})
	}
	return f
}

func TestEndpoints(t *testing.T) {
	f := file(
		`{"type":"vless","server":"192.0.2.10","server_port":443}`,
		`{"type":"vless","server":"192.0.2.10","server_port":443,"tls":{"server_name":"b.example"}}`,
		`{"type":"hysteria2","server":"192.0.2.10","server_port":443}`,
		`{"type":"shadowsocks","server":"2001:db8::1","server_port":8388}`,
		`{"type":"vless","server":"::ffff:198.51.100.7","server_port":8443,"transport":{"type":"quic"}}`,
	)
	got, err := f.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	want := []Endpoint{
		{a("192.0.2.10"), 443, "tcp"},
		{a("192.0.2.10"), 443, "udp"},
		{a("2001:db8::1"), 8388, "tcp"},
		{a("2001:db8::1"), 8388, "udp"},
		{a("198.51.100.7"), 8443, "udp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for i, bad := range []string{
		`{"type":"vless","server":"entry.example","server_port":443}`,
		`{"type":"hysteria2","server":"192.0.2.1","server_ports":["20000:30000"]}`,
		`{"type":"vless","server":"192.0.2.1"}`,
	} {
		if _, err := file(bad).Endpoints(); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestMarkedResolver(t *testing.T) {
	f := file(`{"type":"vless","server":"192.0.2.10","server_port":443,"routing_mark":1}`)
	hops, err := f.MarkedResolver(0x4d56)(path.PathSpec{ID: "a"})
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(hops[0], &obj); err != nil {
		t.Fatal(err)
	}
	if obj["routing_mark"] != float64(0x4d56) || obj["server"] != "192.0.2.10" {
		t.Fatalf("hop: %s", hops[0])
	}
	if !strings.Contains(string(f.Paths[0].Outbound), `"routing_mark":1`) {
		t.Fatal("resolver modified the file")
	}
	if _, err := f.MarkedResolver(1)(path.PathSpec{ID: "zz"}); err == nil {
		t.Fatal("unknown path resolved")
	}
}
