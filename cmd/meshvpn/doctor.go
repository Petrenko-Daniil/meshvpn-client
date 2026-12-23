package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"meshvpn.local/client/enroll"
	"meshvpn.local/client/pathconf"
	"meshvpn.local/core/authurl"
	"meshvpn.local/core/hlc"
	csync "meshvpn.local/core/sync"
)

const (
	doctorOK   = "ok"
	doctorWarn = "warn"
	doctorFail = "fail"
	doctorSkip = "skip"

	doctorClockWarn = 2 * time.Minute
	doctorClockFail = 5 * time.Minute
	doctorFutureTol = 5 * time.Minute
	doctorMaxText   = 256
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type doctorSummary struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

type doctorReport struct {
	OK        bool          `json:"ok"`
	OS        string        `json:"os"`
	Arch      string        `json:"arch"`
	CheckedAt time.Time     `json:"checked_at"`
	Summary   doctorSummary `json:"summary"`
	Checks    []doctorCheck `json:"checks"`
}

type doctorDeps struct {
	now              func() time.Time
	health           func(ctx context.Context, a enroll.Authority, timeout time.Duration) (*csync.HealthResponse, error)
	dialTCP          func(ctx context.Context, addr string) error
	checkPerms       func(stateDir string) doctorCheck
	checkTUNPriv     func() doctorCheck
	checkTooling     func() doctorCheck
	checkVPNConflict func(ctx context.Context, killSwitchLikely bool) doctorCheck
	lookupHost       func(ctx context.Context, host string) ([]string, error)
	processAlive     func(pid int) bool
	rulesFile        string
	// goos selects the `up` TUN profile used to validate --rules; empty means
	// runtime.GOOS. Injected so tests do not depend on the host OS.
	goos string
}

var doctorDepsProvider = defaultDoctorDeps

func defaultDoctorDeps() doctorDeps {
	return doctorDeps{
		now: func() time.Time { return time.Now().UTC() },
		health: func(ctx context.Context, a enroll.Authority, timeout time.Duration) (*csync.HealthResponse, error) {
			c := enroll.NewAuthorityClient()
			c.Timeout = timeout
			return c.Health(ctx, a)
		},
		dialTCP: func(ctx context.Context, addr string) error {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return err
			}
			_ = conn.Close()
			return nil
		},
		checkPerms:       checkStateDirPerms,
		checkTUNPriv:     checkTUNAndPrivileges,
		checkTooling:     checkPlatformTooling,
		checkVPNConflict: checkVPNConflict,
		lookupHost:       net.DefaultResolver.LookupHost,
		processAlive:     processAlive,
	}
}

func cmdDoctor(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "client state directory (default: platform state dir)")
	rulesFile := addRulesFlag(fs)
	timeout := fs.Duration("timeout", 5*time.Second, "per-endpoint probe timeout")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no positional arguments")
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	dir := resolveStateDir(*stateDir)
	deps := doctorDepsProvider()
	deps.rulesFile = *rulesFile
	rep := runDoctor(context.Background(), dir, *timeout, deps)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		formatDoctor(stdout, rep)
	}
	if rep.Summary.Fail > 0 {
		return fmt.Errorf("%d check(s) failed", rep.Summary.Fail)
	}
	return nil
}

func formatDoctor(w io.Writer, rep doctorReport) {
	for _, c := range rep.Checks {
		label := "[" + strings.ToUpper(c.Status) + "]"
		_, _ = fmt.Fprintf(w, "%-6s %s: %s\n", label, c.Name, c.Detail)
		if c.Hint != "" {
			_, _ = fmt.Fprintf(w, "       fix: %s\n", c.Hint)
		}
	}
	_, _ = fmt.Fprintf(w, "summary: %d ok, %d warn, %d fail, %d skip\n",
		rep.Summary.OK, rep.Summary.Warn, rep.Summary.Fail, rep.Summary.Skip)
}

func runDoctor(ctx context.Context, stateDir string, timeout time.Duration, deps doctorDeps) doctorReport {
	if deps.now == nil {
		deps.now = func() time.Time { return time.Now().UTC() }
	}
	if deps.processAlive == nil {
		deps.processAlive = processAlive
	}
	now := deps.now().UTC()
	red := newDoctorRedactor()
	store := enroll.NewStore(stateDir).WithClock(func() time.Time { return now })

	rep := doctorReport{
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		CheckedAt: now,
	}

	// Read-only probe of enrollment state, device key, and active bundle.
	st, key, active, cfg, enrollCheck, bundleCheck := inspectDoctorState(store, now, red)
	if st != nil {
		red.addState(st)
	}
	if key != nil {
		red.addKey(key)
	}
	if active != nil && active.Verified != nil && active.Verified.Creds != nil {
		red.addTokenBytes(active.Verified.Creds.BundleToken)
	}
	if cfg != nil {
		red.addPathConf(cfg)
	}

	rep.Checks = append(rep.Checks, enrollCheck, bundleCheck)
	if st != nil {
		rep.Checks = append(rep.Checks, authorityListCheck(store, st))
	}

	// Detect whether `meshvpn up` is running so unreachable direct probes
	// can warn that the kill switch may be intercepting traffic.
	killSwitchLikely := isTUNRunning(stateDir, now, deps.processAlive)

	// Reach authorities (read-only GET /v1/health) and collect server time for
	// clock skew check.
	var authCheck, clockCheck doctorCheck
	if auths := store.Authorities(st); len(auths) > 0 {
		authCheck, clockCheck = checkAuthoritiesAndClock(ctx, auths, timeout, killSwitchLikely, deps, red)
	} else {
		authCheck = doctorCheck{
			Name:   "authority_reachability",
			Status: doctorSkip,
			Detail: "no authorities configured",
		}
		clockCheck = doctorCheck{
			Name:   "clock_skew",
			Status: doctorSkip,
			Detail: "authority time unavailable",
		}
	}
	rep.Checks = append(rep.Checks, clockCheck)

	if deps.checkPerms != nil {
		rep.Checks = append(rep.Checks, deps.checkPerms(stateDir))
	}
	if deps.checkTUNPriv != nil {
		rep.Checks = append(rep.Checks, deps.checkTUNPriv())
	}
	if deps.checkTooling != nil {
		rep.Checks = append(rep.Checks, deps.checkTooling())
	}

	vpnConflict := false
	if deps.checkVPNConflict != nil {
		vctx, cancel := context.WithTimeout(ctx, timeout)
		vc := deps.checkVPNConflict(vctx, killSwitchLikely)
		cancel()
		vpnConflict = vc.Status == doctorWarn || vc.Status == doctorFail
		rep.Checks = append(rep.Checks, vc)
	}
	rep.Checks = append(rep.Checks, checkDNSResolution(ctx, timeout, killSwitchLikely, vpnConflict, deps, red))

	rep.Checks = append(rep.Checks, authCheck)
	rep.Checks = append(rep.Checks, checkEntriesReachable(ctx, cfg, timeout, killSwitchLikely, deps, red))
	if deps.rulesFile != "" {
		goos := deps.goos
		if goos == "" {
			goos = runtime.GOOS
		}
		rep.Checks = append(rep.Checks, evaluateLocalRules(deps.rulesFile, goos))
	}

	for i := range rep.Checks {
		// The authority_list detail is already reduced to scheme://host:port
		// by authurl.Redact; the literal-host redaction would blank the host.
		if rep.Checks[i].Name != authorityListCheckName {
			rep.Checks[i].Detail = red.clean(rep.Checks[i].Detail)
		}
		rep.Checks[i].Hint = red.clean(rep.Checks[i].Hint)
		switch rep.Checks[i].Status {
		case doctorOK:
			rep.Summary.OK++
		case doctorWarn:
			rep.Summary.Warn++
		case doctorFail:
			rep.Summary.Fail++
		case doctorSkip:
			rep.Summary.Skip++
		}
	}
	rep.OK = rep.Summary.Fail == 0
	return rep
}

const authorityListCheckName = "authority_list"

// authorityListCheck reports the authority addresses in use and warns when
// the stored signed list was rejected (no usable entry, or its signer revoked).
func authorityListCheck(store *enroll.Store, st *enroll.State) doctorCheck {
	c := doctorCheck{Name: authorityListCheckName, Status: doctorOK}
	info := store.AuthorityListStatus(st)
	if len(info.Addresses) == 0 {
		c.Status = doctorSkip
		c.Detail = "no authorities configured"
		return c
	}
	addrs := make([]string, 0, len(info.Addresses))
	for _, a := range info.Addresses {
		addrs = append(addrs, authurl.Redact(a.URL))
	}
	c.Detail = fmt.Sprintf("source=%s, entries=%d: %s", info.Source, len(info.Addresses), strings.Join(addrs, ", "))
	if info.Fallback > 0 {
		c.Detail += fmt.Sprintf(" (+%d fallback)", info.Fallback)
	}
	switch {
	case info.SignerRevoked:
		c.Status = doctorWarn
		c.Detail = "stored authority list is signed by a revoked key; " + c.Detail
		c.Hint = "have the network admin publish a new authority list (meshctl authority publish)"
	case info.Unusable:
		c.Status = doctorWarn
		c.Detail = "stored authority list was rejected (no usable entry on the installed chain); " + c.Detail
		c.Hint = "run 'meshvpn bundle update' to fetch a bundle with a valid authority list"
	}
	return c
}

func isTUNRunning(stateDir string, now time.Time, alive func(int) bool) bool {
	rep, err := readStatus(stateDir, now, alive)
	if err != nil {
		return false
	}
	return rep.Running && rep.Mode == "tun"
}

func inspectDoctorState(store *enroll.Store, now time.Time, red *doctorRedactor) (
	st *enroll.State,
	key *enroll.DeviceKey,
	active *enroll.ActiveBundle,
	cfg *pathconf.File,
	enrollCheck doctorCheck,
	bundleCheck doctorCheck,
) {
	enrollCheck = doctorCheck{Name: "enrollment"}
	bundleCheck = doctorCheck{Name: "bundle", Status: doctorSkip, Detail: "no enrollment state"}

	hasState := store.HasState()
	hasBundle := store.HasActiveBundle()
	keyPath := enroll.KeyPath(store.Dir())
	_, keyStatErr := os.Lstat(keyPath)
	hasKey := keyStatErr == nil

	if !hasState {
		enrollCheck.Status = doctorFail
		if hasKey {
			enrollCheck.Detail = "device key exists, but client is not enrolled"
		} else {
			enrollCheck.Detail = "client is not enrolled"
		}
		enrollCheck.Hint = "run 'meshvpn enroll <invite>' to enroll this device"
		return nil, nil, nil, nil, enrollCheck, bundleCheck
	}

	var err error
	st, err = store.LoadState()
	if err != nil {
		enrollCheck.Status = doctorFail
		enrollCheck.Detail = "state.json is invalid or unreadable: " + err.Error()
		enrollCheck.Hint = "check file permissions or re-enroll with 'meshvpn enroll --force <invite>'"
		return nil, nil, nil, nil, enrollCheck, bundleCheck
	}
	red.addState(st)
	auths := store.Authorities(st)
	for _, a := range auths {
		red.addAuthority(a)
	}

	key, err = enroll.LoadKey(store.Dir())
	if err != nil {
		enrollCheck.Status = doctorFail
		if errors.Is(err, enroll.ErrKeyNotFound) {
			enrollCheck.Detail = "device key is missing"
			enrollCheck.Hint = "restore device.key or re-enroll with 'meshvpn enroll --force <invite>'"
		} else {
			enrollCheck.Detail = "device key is invalid or unreadable: " + err.Error()
			enrollCheck.Hint = "restore device.key or re-enroll with 'meshvpn enroll --force <invite>'"
		}
		return st, nil, nil, nil, enrollCheck, bundleCheck
	}
	red.addKey(key)

	seqDesc := "none"
	if st.Bundle != nil {
		seqDesc = fmt.Sprintf("%d", st.Bundle.Seq)
	}
	if len(auths) == 0 {
		enrollCheck.Status = doctorWarn
		enrollCheck.Detail = fmt.Sprintf("enrolled without authority entries (bundle_seq=%s)", seqDesc)
		enrollCheck.Hint = "re-enroll with an authority invite to enable updates and clock checks"
	} else {
		enrollCheck.Status = doctorOK
		enrollCheck.Detail = fmt.Sprintf("enrolled (authorities=%d, bundle_seq=%s)", len(auths), seqDesc)
	}

	if !hasBundle {
		bundleCheck = doctorCheck{
			Name:   "bundle",
			Status: doctorFail,
			Detail: "no active bundle installed",
			Hint:   "run 'meshvpn bundle update' or 'meshvpn enroll <invite>'",
		}
		return st, key, nil, nil, enrollCheck, bundleCheck
	}

	active, err = store.LoadActiveVerified()
	if err != nil {
		bundleCheck = doctorCheck{
			Name:   "bundle",
			Status: doctorFail,
			Detail: "active bundle verification failed: " + err.Error(),
			Hint:   "run 'meshvpn bundle update' or import a fresh bundle with 'meshvpn up --bundle <file>'",
		}
		return st, key, nil, nil, enrollCheck, bundleCheck
	}
	if active.Verified != nil && active.Verified.Creds != nil {
		red.addTokenBytes(active.Verified.Creds.BundleToken)
	}

	cfg, err = pathconf.FromBundle(active.Verified.View, active.Verified.Creds, active.NowHLC)
	if err == nil {
		red.addPathConf(cfg)
	} else if !errors.Is(err, pathconf.ErrNoCredentials) {
		bundleCheck = doctorCheck{
			Name:   "bundle",
			Status: doctorWarn,
			Detail: fmt.Sprintf("seq=%d verified, but paths could not be compiled: %s", active.Verified.Bundle.Seq, err.Error()),
			Hint:   "run 'meshvpn bundle update' to fetch an updated bundle",
		}
		return st, key, active, nil, enrollCheck, bundleCheck
	}

	bundleCheck = evaluateBundleFreshness(active, now)
	return st, key, active, cfg, enrollCheck, bundleCheck
}

func evaluateBundleFreshness(active *enroll.ActiveBundle, now time.Time) doctorCheck {
	seq := active.Verified.Bundle.Seq
	var parts []string
	parts = append(parts, fmt.Sprintf("seq=%d", seq))

	if active.Verified.Bundle.Created > 0 {
		created := time.UnixMilli(hlc.FromUint64(active.Verified.Bundle.Created).Physical()).UTC()
		if created.After(now.Add(doctorFutureTol)) {
			ahead := created.Sub(now)
			return doctorCheck{
				Name:   "bundle",
				Status: doctorWarn,
				Detail: fmt.Sprintf("seq=%d, bundle created in the future by %s (check system clock)", seq, formatCompactDuration(ahead)),
				Hint:   "sync the system clock (NTP)",
			}
		}
		if age := now.Sub(created); age >= 0 {
			parts = append(parts, "age="+formatCompactDuration(age))
		} else {
			parts = append(parts, "age=0s")
		}
	}

	softAt := active.SoftExpiryAt()
	if active.SoftExpired && !softAt.IsZero() {
		ago := max(time.Duration(0), now.Sub(softAt))
		parts = append(parts, fmt.Sprintf("soft-expired %s ago (soft_expiry=%s)", formatCompactDuration(ago), softAt.Format(time.RFC3339)))
		return doctorCheck{
			Name:   "bundle",
			Status: doctorWarn,
			Detail: strings.Join(parts, ", "),
			Hint:   "run 'meshvpn bundle update' when online",
		}
	}
	if !softAt.IsZero() {
		rem := max(time.Duration(0), softAt.Sub(now))
		parts = append(parts, "soft_expiry_in="+formatCompactDuration(rem))
	}
	return doctorCheck{
		Name:   "bundle",
		Status: doctorOK,
		Detail: strings.Join(parts, ", "),
	}
}

func checkAuthoritiesAndClock(
	ctx context.Context,
	authorities []enroll.Authority,
	timeout time.Duration,
	killSwitchLikely bool,
	deps doctorDeps,
	red *doctorRedactor,
) (authCheck doctorCheck, clockCheck doctorCheck) {
	authCheck = doctorCheck{Name: "authority_reachability"}
	clockCheck = doctorCheck{Name: "clock_skew", Status: doctorSkip, Detail: "authority time unavailable"}

	if deps.health == nil {
		authCheck.Status = doctorSkip
		authCheck.Detail = "authority health check disabled"
		return authCheck, clockCheck
	}

	reachable := 0
	healthy := 0
	var firstErr string
	var bestRTT time.Duration
	haveRTT := false
	haveClock := false
	var skew time.Duration
	var clockAuthIdx int

	for i, a := range authorities {
		red.addAuthority(a)
		t0 := deps.now()
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		resp, err := deps.health(reqCtx, a, timeout)
		cancel()
		rtt := max(time.Duration(0), deps.now().Sub(t0))

		if err != nil {
			if firstErr == "" {
				firstErr = red.clean(err.Error())
			}
			continue
		}
		reachable++
		if !haveRTT || rtt < bestRTT {
			bestRTT = rtt
			haveRTT = true
		}
		if resp != nil && resp.OK {
			healthy++
		} else if firstErr == "" {
			firstErr = "authority reported not ok"
		}
		if !haveClock && resp != nil && resp.TimeHLC > 0 {
			authMs := hlc.FromUint64(resp.TimeHLC).Physical()
			authTime := time.UnixMilli(authMs).UTC()
			localMid := t0.UTC().Add(rtt / 2)
			skew = localMid.Sub(authTime)
			clockAuthIdx = i + 1
			haveClock = true
		}
	}

	total := len(authorities)
	switch {
	case healthy == total:
		authCheck.Status = doctorOK
		authCheck.Detail = fmt.Sprintf("%d/%d authority endpoint(s) reachable (rtt=%dms)", healthy, total, bestRTT.Milliseconds())
	case reachable > 0:
		authCheck.Status = doctorWarn
		if healthy < reachable {
			authCheck.Detail = fmt.Sprintf("%d/%d authority endpoint(s) healthy (%d reachable)", healthy, total, reachable)
		} else {
			authCheck.Detail = fmt.Sprintf("%d/%d authority endpoint(s) reachable", reachable, total)
		}
		if firstErr != "" {
			authCheck.Detail += "; error: " + firstErr
		}
		authCheck.Hint = "check internet connectivity, firewall, or try again later"
	default:
		authCheck.Status = doctorFail
		authCheck.Detail = fmt.Sprintf("0/%d authority endpoint(s) reachable", total)
		if firstErr != "" {
			authCheck.Detail += " (" + firstErr + ")"
		}
		if killSwitchLikely {
			authCheck.Hint = "if 'meshvpn up' is running, the kill switch may block direct probes; check 'meshvpn status' or internet connectivity"
		} else {
			authCheck.Hint = "check internet connectivity, system clock, and firewall/censorship; run 'meshvpn bundle update' once online"
		}
	}

	if haveClock {
		absSkew := skew
		if absSkew < 0 {
			absSkew = -absSkew
		}
		skewStr := formatSignedDuration(skew)
		clockCheck.Detail = fmt.Sprintf("skew=%s against authority #%d", skewStr, clockAuthIdx)
		switch {
		case absSkew > doctorClockFail:
			clockCheck.Status = doctorFail
			clockCheck.Hint = "sync the system clock (NTP); skew over 5m can break TLS and bundle validation"
		case absSkew > doctorClockWarn:
			clockCheck.Status = doctorWarn
			clockCheck.Hint = "sync the system clock (NTP) to avoid bundle and TLS failures"
		default:
			clockCheck.Status = doctorOK
		}
	}
	return authCheck, clockCheck
}

func checkEntriesReachable(
	ctx context.Context,
	cfg *pathconf.File,
	timeout time.Duration,
	killSwitchLikely bool,
	deps doctorDeps,
	red *doctorRedactor,
) doctorCheck {
	if cfg == nil {
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorSkip,
			Detail: "no verified active bundle",
		}
	}
	eps, err := cfg.Endpoints()
	if err != nil {
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorFail,
			Detail: "cannot inspect entry endpoints: " + red.clean(err.Error()),
			Hint:   "run 'meshvpn bundle update' to fetch a valid bundle",
		}
	}
	var tcpEps []pathconf.Endpoint
	udpCount := 0
	for _, e := range eps {
		red.addLiteral(e.Addr.String())
		red.addLiteral(net.JoinHostPort(e.Addr.String(), fmt.Sprintf("%d", e.Port)))
		switch e.Proto {
		case "tcp":
			tcpEps = append(tcpEps, e)
		case "udp":
			udpCount++
		}
	}
	if len(tcpEps) == 0 {
		if udpCount > 0 {
			return doctorCheck{
				Name:   "entries_reachable",
				Status: doctorSkip,
				Detail: fmt.Sprintf("0 TCP entries to probe; %d UDP entry endpoint(s) not probed (connectionless)", udpCount),
			}
		}
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorSkip,
			Detail: "no entry endpoints in active bundle",
		}
	}
	if deps.dialTCP == nil {
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorSkip,
			Detail: "entry reachability probe disabled",
		}
	}

	okCount := 0
	var firstErr string
	for _, e := range tcpEps {
		addr := net.JoinHostPort(e.Addr.String(), fmt.Sprintf("%d", e.Port))
		dctx, cancel := context.WithTimeout(ctx, timeout)
		derr := deps.dialTCP(dctx, addr)
		cancel()
		if derr == nil {
			okCount++
			continue
		}
		if firstErr == "" {
			firstErr = red.clean(derr.Error())
		}
	}

	detail := fmt.Sprintf("%d/%d TCP entry endpoint(s) reachable", okCount, len(tcpEps))
	if udpCount > 0 {
		detail += fmt.Sprintf(", %d UDP not probed", udpCount)
	}
	switch {
	case okCount == len(tcpEps):
		return doctorCheck{Name: "entries_reachable", Status: doctorOK, Detail: detail}
	case okCount > 0:
		if firstErr != "" {
			detail += "; error: " + firstErr
		}
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorWarn,
			Detail: detail,
			Hint:   "some entries are unreachable; MeshVPN will prefer reachable paths",
		}
	default:
		if firstErr != "" {
			detail += " (" + firstErr + ")"
		}
		hint := "check internet connectivity or firewall; entries may be blocked on this network"
		if killSwitchLikely {
			hint = "if 'meshvpn up' is running, the kill switch may block direct probes; check 'meshvpn status'"
		}
		return doctorCheck{
			Name:   "entries_reachable",
			Status: doctorFail,
			Detail: detail,
			Hint:   hint,
		}
	}
}

var doctorDNSProbeHosts = []string{"example.com", "one.one.one.one"}

func checkDNSResolution(
	ctx context.Context,
	timeout time.Duration,
	killSwitchLikely bool,
	vpnConflict bool,
	deps doctorDeps,
	red *doctorRedactor,
) doctorCheck {
	if deps.lookupHost == nil {
		return doctorCheck{
			Name:   "dns_resolution",
			Status: doctorSkip,
			Detail: "DNS resolution check disabled",
		}
	}

	var firstErr string
	for _, host := range doctorDNSProbeHosts {
		t0 := deps.now()
		dctx, cancel := context.WithTimeout(ctx, timeout)
		addrs, err := deps.lookupHost(dctx, host)
		cancel()
		rtt := max(time.Duration(0), deps.now().Sub(t0))

		if err == nil && len(addrs) > 0 {
			return doctorCheck{
				Name:   "dns_resolution",
				Status: doctorOK,
				Detail: fmt.Sprintf("system DNS resolved (rtt=%dms)", rtt.Milliseconds()),
			}
		}
		if firstErr == "" {
			if err != nil {
				firstErr = describeDNSError(err, host, red)
			} else {
				firstErr = "empty DNS response"
			}
		}
	}

	detail := "system DNS did not resolve any test domain"
	if firstErr != "" {
		detail += " (" + firstErr + ")"
	}
	hint := "check your internet connection and system DNS settings (for example, reconnect to Wi-Fi/Ethernet, check your resolver service such as systemd-resolved, or switch to a public DNS server)"
	switch {
	case killSwitchLikely:
		hint = "if 'meshvpn up' is running, the kill switch may block direct DNS queries; check 'meshvpn status', or stop the tunnel with 'meshvpn down' if DNS is stuck"
	case vpnConflict:
		hint = "another VPN or proxy appears to be active and may have broken DNS; disconnect it and check your internet and DNS settings"
	}
	return doctorCheck{
		Name:   "dns_resolution",
		Status: doctorFail,
		Detail: detail,
		Hint:   hint,
	}
}

func describeDNSError(err error, host string, red *doctorRedactor) string {
	strip := []string{host}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.Name != "" {
			strip = append(strip, dnsErr.Name)
		}
		if dnsErr.Server != "" {
			strip = append(strip, dnsErr.Server)
		}
		switch {
		case dnsErr.IsTimeout:
			return "DNS query timed out"
		case dnsErr.IsNotFound:
			return "domain not found"
		case dnsErr.IsTemporary:
			return "temporary DNS failure"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DNS query timed out"
	}
	msg := err.Error()
	for _, s := range strip {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "[REDACTED]")
		}
	}
	return red.clean(msg)
}

func formatCompactDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	d = d.Round(time.Second)
	if d >= 48*time.Hour {
		days := d / (24 * time.Hour)
		rem := (d % (24 * time.Hour)) / time.Hour
		if rem > 0 {
			return fmt.Sprintf("%dd%dh", days, rem)
		}
		return fmt.Sprintf("%dd", days)
	}
	if d >= time.Hour {
		h := d / time.Hour
		m := (d % time.Hour) / time.Minute
		if m > 0 {
			return fmt.Sprintf("%dh%dm", h, m)
		}
		return fmt.Sprintf("%dh", h)
	}
	if d >= time.Minute {
		m := d / time.Minute
		s := (d % time.Minute) / time.Second
		if s > 0 {
			return fmt.Sprintf("%dm%ds", m, s)
		}
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%ds", int64(d.Seconds()))
}

func formatSignedDuration(d time.Duration) string {
	if d < 0 {
		return "-" + formatCompactDuration(-d)
	}
	if d == 0 {
		return "0s"
	}
	return "+" + formatCompactDuration(d)
}

var (
	reDoctorInvite    = regexp.MustCompile(`meshvpn-invite:[^\s'"<>)]+`)
	reDoctorURL       = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'"<>)]+`)
	reDoctorAuthHdr   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s,;'"<>)]+`)
	reDoctorKV        = regexp.MustCompile(`(?i)\b(password|passwd|token|bundle_token|secret|private_key|box_private_key|preshared_key|public_key|authorization|auth|uuid|key|sni|server_name|server|address|host)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;)\]]+)`)
	reDoctorIPv4Port  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	reDoctorBracketV6 = regexp.MustCompile(`\[[0-9a-fA-F:]+\](?::\d{1,5})?`)
	reDoctorLongHex   = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

// doctorRedactor strips known secret literals (keys, tokens, authority URLs,
// server addresses, SNIs) and secret-like patterns from diagnostic strings.
type doctorRedactor struct {
	literals []string
}

func newDoctorRedactor() *doctorRedactor {
	return &doctorRedactor{}
}

func (r *doctorRedactor) addLiteral(s string) {
	if r == nil {
		return
	}
	s = strings.TrimSpace(s)
	if len(s) < 4 {
		return
	}
	if !slices.Contains(r.literals, s) {
		r.literals = append(r.literals, s)
	}
}

func (r *doctorRedactor) addState(st *enroll.State) {
	if r == nil || st == nil {
		return
	}
	r.addLiteral(st.NetworkID)
	r.addLiteral(st.DeviceID)
	r.addLiteral(st.BundleToken)
	for _, a := range st.Authorities {
		r.addAuthority(a)
	}
	if st.Bundle != nil {
		r.addLiteral(st.Bundle.BundleHash)
		r.addLiteral(st.Bundle.ChainHead)
		r.addLiteral(st.Bundle.OpsDigest)
		for _, h := range st.Bundle.ChainPath {
			r.addLiteral(h)
		}
	}
}

func (r *doctorRedactor) addAuthority(a enroll.Authority) {
	if r == nil {
		return
	}
	r.addLiteral(a.URL)
	r.addLiteral(a.PinKey)
	r.addLiteral(a.PinID)
	if u, err := url.Parse(a.URL); err == nil {
		r.addLiteral(u.Host)
		r.addLiteral(u.Hostname())
		r.addLiteral(strings.Trim(u.Path, "/"))
	}
}

func (r *doctorRedactor) addKey(k *enroll.DeviceKey) {
	if r == nil || k == nil {
		return
	}
	r.addLiteral(hex.EncodeToString(k.Private[:]))
	r.addLiteral(hex.EncodeToString(k.Public[:]))
	r.addLiteral(base64.RawURLEncoding.EncodeToString(k.Private[:]))
	r.addLiteral(base64.StdEncoding.EncodeToString(k.Private[:]))
	r.addLiteral(base64.RawURLEncoding.EncodeToString(k.Public[:]))
	r.addLiteral(base64.StdEncoding.EncodeToString(k.Public[:]))
}

func (r *doctorRedactor) addTokenBytes(tok []byte) {
	if r == nil || len(tok) == 0 {
		return
	}
	r.addLiteral(hex.EncodeToString(tok))
	r.addLiteral(base64.RawURLEncoding.EncodeToString(tok))
	r.addLiteral(base64.StdEncoding.EncodeToString(tok))
}

func (r *doctorRedactor) addPathConf(cfg *pathconf.File) {
	if r == nil || cfg == nil {
		return
	}
	for _, p := range cfg.Paths {
		d := pathconf.DomainOf(p.Outbound)
		r.addLiteral(d.Endpoint)
		r.addLiteral(d.SNI)
		r.addJSONSecrets(p.Outbound)
		r.addJSONSecrets(p.Inner)
	}
}

func (r *doctorRedactor) addJSONSecrets(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return
	}
	r.walkSecrets(obj)
}

func (r *doctorRedactor) walkSecrets(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			switch lk {
			case "server", "address", "server_name", "uuid", "password", "private_key", "public_key", "preshared_key", "short_id", "path", "token", "bearer", "secret", "key", "auth":
				if s, ok := val.(string); ok {
					r.addLiteral(s)
				}
			default:
				r.walkSecrets(val)
			}
		}
	case []any:
		for _, item := range x {
			r.walkSecrets(item)
		}
	}
}

func (r *doctorRedactor) clean(s string) string {
	if s == "" {
		return ""
	}
	// Strip control characters and collapse whitespace first.
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, ch := range s {
		if ch < 0x20 || ch == 0x7f {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if ch == ' ' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		lastSpace = false
		b.WriteRune(ch)
	}
	out := strings.TrimSpace(b.String())

	// Replace longest known literals first so full URLs/host:port redact cleanly.
	if r != nil && len(r.literals) > 0 {
		sorted := slices.Clone(r.literals)
		slices.SortFunc(sorted, func(a, b string) int {
			return len(b) - len(a)
		})
		for _, lit := range sorted {
			if strings.Contains(out, lit) {
				out = strings.ReplaceAll(out, lit, "[REDACTED]")
			}
		}
	}

	out = reDoctorInvite.ReplaceAllString(out, "meshvpn-invite:[REDACTED]")
	out = reDoctorURL.ReplaceAllString(out, "[REDACTED_URL]")
	out = reDoctorAuthHdr.ReplaceAllString(out, "$1 [REDACTED]")
	out = reDoctorKV.ReplaceAllString(out, "$1$2[REDACTED]")
	out = reDoctorBracketV6.ReplaceAllString(out, "[REDACTED_IP]")
	out = reDoctorIPv4Port.ReplaceAllStringFunc(out, redactIPv4Match)
	out = redactBareIPv6(out)
	out = reDoctorLongHex.ReplaceAllString(out, "[REDACTED]")

	if len(out) > doctorMaxText {
		out = out[:doctorMaxText]
	}
	return out
}

func redactIPv4Match(m string) string {
	host := m
	if h, _, err := net.SplitHostPort(m); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		return "[REDACTED_IP]"
	}
	return m
}

func redactBareIPv6(s string) string {
	fields := strings.Fields(s)
	changed := false
	for i, f := range fields {
		if !strings.Contains(f, ":") {
			continue
		}
		prefix := ""
		candidate := f
		if idx := strings.LastIndexByte(f, '='); idx >= 0 {
			prefix = f[:idx+1]
			candidate = f[idx+1:]
		}
		trimmed := strings.Trim(candidate, "()[]{}\"',;")
		if !strings.Contains(trimmed, ":") {
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is6() {
			fields[i] = prefix + strings.Replace(candidate, trimmed, "[REDACTED_IP]", 1)
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(fields, " ")
}
