package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"meshvpn.local/client/enroll"
)

func resolveStateDir(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	return enroll.DefaultStateDir()
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	force := fs.Bool("force", false, "overwrite an existing device key")
	asJSON := fs.Bool("json", false, "print public key as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	dir := resolveStateDir(*stateDir)
	pub, err := enroll.GenerateKey(dir, *force)
	if err != nil {
		return err
	}
	pubHex := hex.EncodeToString(pub[:])
	if *asJSON {
		return json.NewEncoder(stdout).Encode(struct {
			BoxPublicKey string `json:"box_public_key"`
		}{BoxPublicKey: pubHex})
	}
	_, err = fmt.Fprintf(stdout, "box_public_key: %s\n", pubHex)
	return err
}

func cmdEnroll(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	force := fs.Bool("force", false, "replace an existing enrollment")
	timeout := fs.Duration("timeout", 30*time.Second, "per-authority request timeout")
	asJSON := fs.Bool("json", false, "print enrollment summary as JSON")
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("need exactly one invite (file path or meshvpn-invite:... URI)")
	}
	inv, err := enroll.ParseInvite(pos[0])
	if err != nil {
		return err
	}
	mgr := enroll.NewManager(resolveStateDir(*stateDir))
	mgr.Client.Timeout = *timeout
	ctx, cancel := context.WithTimeout(context.Background(), *timeout*time.Duration(max(1, len(inv.Authorities))))
	defer cancel()

	res, err := mgr.Enroll(ctx, inv, *force)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(stdout).Encode(struct {
			Status     string `json:"status"`
			NetworkID  string `json:"network_id"`
			DeviceID   string `json:"device_id"`
			Seq        uint64 `json:"seq"`
			BundleHash string `json:"bundle_hash"`
			ChainHead  string `json:"chain_head"`
			Authority  string `json:"authority"`
		}{
			Status:     string(res.Status),
			NetworkID:  inv.NetworkID,
			DeviceID:   inv.DeviceID,
			Seq:        res.Seq,
			BundleHash: hex.EncodeToString(res.BundleHash[:]),
			ChainHead:  hex.EncodeToString(res.ChainHead[:]),
			Authority:  res.AuthorityURL,
		})
	}
	_, err = fmt.Fprintf(stdout, "enrolled network=%s device=%s seq=%d status=%s authority=%s\n",
		inv.NetworkID, inv.DeviceID, res.Seq, res.Status, res.AuthorityURL)
	return err
}

func cmdBundle(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: meshvpn bundle update [--state-dir DIR] [--timeout 30s] [--json]")
	}
	sub := args[0] //nolint:gosec // G602: len(args) >= 1 checked above
	switch sub {
	case "update":
		return cmdBundleUpdate(args[1:], stdout, stderr) //nolint:gosec // G602: len(args) >= 1 checked above
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "usage: meshvpn bundle update [--state-dir DIR] [--timeout 30s] [--json]")
		return nil
	default:
		return fmt.Errorf("unknown bundle subcommand %q (expected: update)", sub)
	}
}

func cmdBundleUpdate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bundle update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	timeout := fs.Duration("timeout", 30*time.Second, "per-authority request timeout")
	asJSON := fs.Bool("json", false, "print update result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	dir := resolveStateDir(*stateDir)
	mgr := enroll.NewManager(dir)
	mgr.Client.Timeout = *timeout
	st, err := mgr.Store.LoadState()
	if err != nil {
		return err
	}
	// Direct first; if no authority is usable directly, the tunnel of a
	// running `up` / `run` (issue #19).
	mgr.Log = newLogger(stderr, "info")
	mgr.Fallback = tunnelFallback(dir, mgr.Log)
	budget := *timeout * time.Duration(max(1, len(st.Authorities))*(1+len(mgr.Fallback)))
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	res, err := mgr.Update(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(stdout).Encode(struct {
			Status       string `json:"status"`
			Seq          uint64 `json:"seq"`
			BundleHash   string `json:"bundle_hash"`
			ChainHead    string `json:"chain_head"`
			Authority    string `json:"authority"`
			Channel      string `json:"channel"`
			TokenUpdated bool   `json:"token_updated"`
		}{
			Status:       string(res.Status),
			Seq:          res.Seq,
			BundleHash:   hex.EncodeToString(res.BundleHash[:]),
			ChainHead:    hex.EncodeToString(res.ChainHead[:]),
			Authority:    res.AuthorityURL,
			Channel:      res.Channel,
			TokenUpdated: res.TokenUpdated,
		})
	}
	if res.Status == enroll.UpdateNotModified {
		_, err = fmt.Fprintf(stdout, "bundle up to date seq=%d authority=%s channel=%s\n", res.Seq, res.AuthorityURL, res.Channel)
		return err
	}
	_, err = fmt.Fprintf(stdout, "bundle updated seq=%d hash=%x authority=%s channel=%s\n", res.Seq, res.BundleHash, res.AuthorityURL, res.Channel)
	return err
}
