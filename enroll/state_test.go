package enroll

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestLoadStateValidatesBundleMeta(t *testing.T) {
	validHash := strings.Repeat("aa", 32)
	validState := func() *State {
		return &State{
			Version:   stateFileVersion,
			NetworkID: strings.Repeat("11", 32),
			DeviceID:  hex.EncodeToString([]byte("dev-1")),
			Bundle: &BundleMeta{
				Seq:        1,
				BundleHash: validHash,
				ChainHead:  validHash,
				ChainPath:  []string{validHash},
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*State)
	}{
		{
			name:   "bad_bundle_hash",
			mutate: func(s *State) { s.Bundle.BundleHash = "not-hex" },
		},
		{
			name:   "empty_chain_path",
			mutate: func(s *State) { s.Bundle.ChainPath = nil },
		},
		{
			name:   "bad_chain_path_entry",
			mutate: func(s *State) { s.Bundle.ChainPath = []string{"abcd"} },
		},
		{
			name:   "bad_ops_digest",
			mutate: func(s *State) { s.Bundle.OpsDigest = "xyz" },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewStore(t.TempDir())
			s := validState()
			tc.mutate(s)
			if err := st.SaveState(s); err != nil {
				t.Fatal(err)
			}
			if _, err := st.LoadState(); err == nil {
				t.Fatalf("LoadState accepted %s", tc.name)
			}
		})
	}
}
