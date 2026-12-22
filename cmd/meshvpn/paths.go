package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
)

// configFlags select the path configuration of `run` and `paths dump`: a
// signed bundle (verified like `up --bundle`), a v0 paths.json, or the active
// enrolled bundle when neither is given.
type configFlags struct {
	paths     *string
	bundle    *string
	stateDir  *string
	networkID *string
	deviceID  *string
}

func addConfigFlags(fs *flag.FlagSet) *configFlags {
	return &configFlags{
		paths:     fs.String("paths", "", "path config v0 (JSON)"),
		bundle:    fs.String("bundle", "", "signed NetworkBundle file (CBOR); verified before use like `up --bundle`"),
		stateDir:  fs.String("state-dir", "", "client state directory (default: platform state dir)"),
		networkID: fs.String("network-id", "", "pinned network_id hex (only needed with --bundle before enroll)"),
		deviceID:  fs.String("device-id", "", "device_id hex (only needed with --bundle before enroll)"),
	}
}

// load resolves the configuration after fs.Parse.
func (c *configFlags) load(log *slog.Logger) (*pathconf.File, error) {
	cfg, _, _, err := c.loadMeta(log)
	return cfg, err
}

func (c *configFlags) loadMeta(log *slog.Logger) (*pathconf.File, uint64, time.Time, error) {
	stateDir := resolveStateDir(*c.stateDir)
	st := enroll.NewStore(stateDir)
	if *c.paths == "" && *c.bundle == "" && !st.HasActiveBundle() {
		if st.HasState() {
			if _, err := st.LoadState(); err != nil {
				return nil, 0, time.Time{}, err
			}
		}
		return nil, 0, time.Time{}, fmt.Errorf("need --paths FILE or --bundle FILE (no enrolled bundle in %s)", stateDir)
	}
	return loadUpConfigMeta(upConfigOptions{
		BundleFile:    *c.bundle,
		PathsFile:     *c.paths,
		PathsExplicit: *c.paths != "",
		StateDir:      stateDir,
		NetworkID:     *c.networkID,
		DeviceID:      *c.deviceID,
	}, log)
}

// cmdPaths is `meshvpn paths dump`: the effective candidate paths as v0
// paths.json, optionally only those of some transports. The output holds
// credentials.
func cmdPaths(args []string, stdout, stderr io.Writer) error {
	var sub string
	var rest []string
	if len(args) > 0 {
		sub, rest = args[0], args[1:]
	}
	if sub != "dump" {
		return errors.New("usage: meshvpn paths dump [--bundle FILE | --paths FILE] [--state-dir DIR] [--transport LIST]")
	}
	fs := flag.NewFlagSet("paths dump", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addConfigFlags(fs)
	transports := fs.String("transport", "", "comma list of transports to keep (e.g. reality-vision,hysteria2,awg); default all")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	cfg, err := cf.load(newLogger(stderr, "warn"))
	if err != nil {
		return err
	}
	if *transports != "" {
		if cfg, err = filterTransports(cfg, strings.Split(*transports, ",")); err != nil {
			return err
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(cfg)
}

// filterTransports keeps the paths whose transport is in keep.
func filterTransports(cfg *pathconf.File, keep []string) (*pathconf.File, error) {
	want := map[string]bool{}
	for _, t := range keep {
		if t = strings.TrimSpace(t); t != "" {
			want[t] = true
		}
	}
	out := *cfg
	out.Paths = nil
	var have []string
	for _, p := range cfg.Paths {
		if !slices.Contains(have, p.Transport) {
			have = append(have, p.Transport)
		}
		if want[p.Transport] {
			out.Paths = append(out.Paths, p)
		}
	}
	if len(out.Paths) == 0 {
		slices.Sort(have)
		return nil, fmt.Errorf("no paths with transport %s (available: %s)", strings.Join(keep, ","), strings.Join(have, ", "))
	}
	return &out, nil
}
