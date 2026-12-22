package localapi

import (
	"strings"
	"testing"

	agentapi "meshvpn.local/client/localapi"
	spec "meshvpn.local/spec/localapi"
)

const testOperator = "S-1-5-21-1111111111-2222222222-3333333333-1001"

func TestBuildSDDL(t *testing.T) {
	got, err := BuildSDDL("")
	if err != nil || got != "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)" {
		t.Fatalf("BuildSDDL(\"\") = %q, %v", got, err)
	}
	got, err = BuildSDDL(testOperator)
	want := "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12018b;;;" + testOperator + ")"
	if err != nil || got != want {
		t.Fatalf("BuildSDDL(operator) = %q, %v; want %q", got, err, want)
	}
	for _, broad := range []string{";;;WD)", ";;;AN)", ";;;NU)", ";;;BU)", ";;;AU)", ";;;IU)"} {
		if strings.Contains(got, broad) {
			t.Errorf("SDDL %q grants %s", got, broad)
		}
	}
}

func TestOperatorAccessMask(t *testing.T) {
	const (
		createPipeInstance = 0x4
		deleteRight        = 0x10000
		writeDAC           = 0x40000
		writeOwner         = 0x80000
		generic            = 0xf0000000
	)
	if operatorAccessMask&(createPipeInstance|deleteRight|writeDAC|writeOwner|generic) != 0 {
		t.Fatalf("operator mask %#x has a forbidden right", operatorAccessMask)
	}
	// FILE_GENERIC_READ|FILE_WRITE_DATA is what a client opens with.
	const clientAccess = 0x120089 | 0x2
	if operatorAccessMask&clientAccess != clientAccess {
		t.Fatalf("operator mask %#x does not cover client access %#x", operatorAccessMask, clientAccess)
	}
}

func TestValidateOperatorSID(t *testing.T) {
	for _, ok := range []string{testOperator, "S-1-12-1-1-2-3-4"} {
		if err := ValidateOperatorSID(ok); err != nil {
			t.Errorf("ValidateOperatorSID(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "WD", "S-1-1-0", "S-1-5-7", "S-1-5-2", "S-1-5-11", "S-1-5-18", "S-1-5-32-545",
		"S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3", "S-1-5-21-1-2-3-01001",
		"S-1-5-21-1-2-3-1001)(A;;FA;;;WD", " " + testOperator,
	} {
		if ValidateOperatorSID(bad) == nil {
			t.Errorf("ValidateOperatorSID(%q) accepted", bad)
		}
		if bad == "" {
			continue
		}
		if _, err := BuildSDDL(bad); err == nil {
			t.Errorf("BuildSDDL(%q) accepted", bad)
		}
	}
}

func TestOpenModeAndPipeMode(t *testing.T) {
	if openMode(true)&flagFirstPipeInstance == 0 {
		t.Error("first instance lacks FILE_FLAG_FIRST_PIPE_INSTANCE")
	}
	if openMode(false)&flagFirstPipeInstance != 0 {
		t.Error("later instance has FILE_FLAG_FIRST_PIPE_INSTANCE")
	}
	if pipeMode&pipeRejectRemoteClients == 0 {
		t.Error("remote clients are not rejected")
	}
}

func TestClassify(t *testing.T) {
	const medium, high, low = 0x2000, 0x3000, 0x1000
	admins := func(attr uint32) []Group { return []Group{{SID: sidAdministrators, Attributes: attr}} }
	tests := []struct {
		name     string
		token    TokenInfo
		operator string
		want     Tier
	}{
		{"system", TokenInfo{UserSID: sidSystem, Integrity: 0x4000}, "", TierAdmin},
		{"elevated admin", TokenInfo{UserSID: testOperator, Groups: admins(groupEnabled), Integrity: high}, "", TierAdmin},
		{"non-elevated admin without record", TokenInfo{UserSID: testOperator, Groups: admins(groupUseDenyOnly), Integrity: medium}, "", TierDenied},
		{"non-elevated operator", TokenInfo{UserSID: testOperator, Groups: admins(groupUseDenyOnly), Integrity: medium}, testOperator, TierOperator},
		{"disabled admin group", TokenInfo{UserSID: testOperator, Groups: admins(0), Integrity: medium}, "", TierDenied},
		{"other user", TokenInfo{UserSID: testOperator[:len(testOperator)-1] + "2", Integrity: medium}, testOperator, TierDenied},
		{"low integrity operator", TokenInfo{UserSID: testOperator, Integrity: low}, testOperator, TierDenied},
		{"unknown integrity", TokenInfo{UserSID: sidSystem}, "", TierDenied},
		{"network admin", TokenInfo{UserSID: testOperator, Groups: append(admins(groupEnabled), Group{SID: sidNetwork}), Integrity: high}, "", TierDenied},
		{"anonymous", TokenInfo{UserSID: sidAnonymous, Integrity: medium}, sidAnonymous, TierDenied},
		{"empty", TokenInfo{}, "", TierDenied},
		{"group as operator", TokenInfo{UserSID: "S-1-1-0", Integrity: medium}, "S-1-1-0", TierDenied},
	}
	for _, tt := range tests {
		if got := Classify(tt.token, tt.operator); got != tt.want {
			t.Errorf("%s: Classify = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestPeerForMatchesAuthPolicy(t *testing.T) {
	policy := AuthPolicy()
	for _, tier := range []Tier{TierAdmin, TierOperator} {
		for _, cmd := range []string{spec.CmdStatus, spec.CmdEvents, spec.CmdConnect, spec.CmdDisconnect, spec.CmdImport} {
			if !policy.AuthorizeCommand(PeerFor(tier, 1), cmd) {
				t.Errorf("tier %d: %s denied", tier, cmd)
			}
		}
	}
	if policy.AuthorizeConnect(PeerFor(TierDenied, 1)) {
		t.Error("denied tier may connect")
	}
	if policy.AuthorizeConnect(agentapi.Peer{UID: 2, GID: 2}) {
		t.Error("unknown uid may connect")
	}
}
