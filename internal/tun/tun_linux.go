//go:build linux

package tun

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"changeme/internal/linuxtun"
)

type linuxSession struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	done   chan struct{}
	ready  chan struct{}
	err    error
	logsMu sync.Mutex
	logs   []string
	tail   string
}

func (s *linuxSession) Write(b []byte) (int, error) {
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	chunks := strings.Split(s.tail+string(b), "\n")
	s.tail = chunks[len(chunks)-1]
	if len(s.tail) > 8192 {
		s.tail = s.tail[len(s.tail)-8192:]
	}
	for _, line := range chunks[:len(chunks)-1] {
		if line = strings.TrimSpace(line); line != "" {
			s.logs = append(s.logs, line)
		}
	}
	if len(s.logs) > 150 {
		s.logs = append([]string(nil), s.logs[len(s.logs)-150:]...)
	}
	return len(b), nil
}
func (s *linuxSession) lastLog() string {
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	if strings.TrimSpace(s.tail) != "" {
		return strings.TrimSpace(s.tail)
	}
	if len(s.logs) > 0 {
		return s.logs[len(s.logs)-1]
	}
	return ""
}
func (s *linuxSession) running() bool {
	select {
	case <-s.done:
		return false
	default:
	}
	select {
	case <-s.ready:
		return true
	default:
		return false
	}
}

type TunManager struct {
	mu                       sync.Mutex
	options                  ZeltunOptions
	session                  *linuxSession
	splitMode                string
	splitApps                []string
	dnsPrimary, dnsSecondary string
}

func NewTunManager() *TunManager {
	return &TunManager{options: DefaultZeltunOptions(), splitMode: "all"}
}
func EnsureWintunDLL() error                 { return nil }
func (t *TunManager) EnsureWintunDLL() error { return nil }
func (t *TunManager) SetZeltunOptions(o ZeltunOptions) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.options = o.Normalize()
}
func (t *TunManager) UpdateDNS(a, b string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dnsPrimary, t.dnsSecondary = a, b
}
func (t *TunManager) UpdateSplitConfig(mode string, apps []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.splitMode, t.splitApps = mode, append([]string(nil), apps...)
}
func (t *TunManager) UpdatePhysicalAdapter(string, net.IP, int) {} // sing-box monitors its underlying default interface.
func (t *TunManager) GetPhysicalAdapterInfo() (PhysicalAdapterInfo, error) {
	return PhysicalAdapterInfo{}, errors.New("physical adapter selection is managed by sing-box")
}

func trustedExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s is missing; install the Splitix package and sing-box: %w", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("refusing untrusted privileged executable %s", path)
	}
	return nil
}
func (t *TunManager) Start(serverHost string, socksPort int, mode string, apps []string, dns1, dns2 string) error {
	return t.StartWithUpstream(serverHost, "127.0.0.1", socksPort, mode, apps, dns1, dns2)
}
func (t *TunManager) StartWithUpstream(serverHost, socksHost string, socksPort int, mode string, apps []string, dns1, dns2 string) error {
	defaultRoute := "proxy:default"
	appRoutes := map[string]string(nil)
	if mode == "whitelist" {
		defaultRoute = "direct"
		appRoutes = make(map[string]string, len(apps))
		for _, app := range apps {
			appRoutes[app] = "proxy:default"
		}
	} else if mode == "blacklist" {
		appRoutes = make(map[string]string, len(apps))
		for _, app := range apps {
			appRoutes[app] = "direct"
		}
	}
	return t.StartWithRoutes(serverHost, []ProxyEndpoint{{ID: "default", Host: socksHost, Port: socksPort}}, defaultRoute, appRoutes, mode, apps, dns1, dns2)
}

// StartWithRoutes activates TUN with multiple independent SOCKS5 upstreams and
// per-application destinations. Only validated loopback proxy endpoints are
// passed to the privileged helper; the helper still owns the routing process.
func (t *TunManager) StartWithRoutes(serverHost string, proxies []ProxyEndpoint, defaultRoute string, appRoutes map[string]string, mode string, apps []string, dns1, dns2 string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if os.Geteuid() == 0 {
		return errors.New("run the Splitix graphical client as a regular user")
	}
	if err := t.stopLocked(); err != nil {
		return err
	}
	for _, p := range []string{"/usr/bin/pkexec", linuxtun.HelperPath, linuxtun.EnginePath} {
		if err := trustedExecutable(p); err != nil {
			return err
		}
	}
	if len(proxies) == 0 || len(proxies) > 16 {
		return errors.New("TUN requires 1–16 active proxy endpoints")
	}
	resolved := make([]linuxtun.ProxyEndpoint, 0, len(proxies))
	for _, p := range proxies {
		ip, _, _, err := ResolveUpstreamTarget(p.Host, p.Port)
		if err != nil {
			return fmt.Errorf("proxy %s: %w", p.ID, err)
		}
		resolved = append(resolved, linuxtun.ProxyEndpoint{ID: p.ID, Host: ip, Port: p.Port})
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if canonical, e := filepath.EvalSymlinks(self); e == nil {
		self = canonical
	}
	mtu := t.options.MTU
	if mtu < 1280 {
		mtu = 1280
	}
	req := linuxtun.Request{
		UID: uint32(os.Getuid()), ClientPath: self, Proxies: resolved,
		DefaultRoute: defaultRoute, AppRoutes: appRoutes,
		Mode: mode, Apps: append([]string(nil), apps...), MTU: mtu, PrimaryDNS: dns1,
		BypassLAN: t.options.BypassLan, BlockQUIC: t.options.BlockQuic, BlockIPv6: t.options.BlockIpv6,
		CleanDNS: t.options.CleanDns, StrictRoute: t.options.StrictAntiLeak, Sniff: t.options.SniSniff,
	}
	if err = req.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(data)+1 >= linuxtun.MaxRequest {
		return errors.New("too many routing rules for the control protocol")
	}
	cmd := exec.Command("/usr/bin/pkexec", linuxtun.HelperPath)
	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return err
	}
	s := &linuxSession{cmd: cmd, input: input, done: make(chan struct{}), ready: make(chan struct{})}
	cmd.Stderr = s
	if err = cmd.Start(); err != nil {
		input.Close()
		return err
	}
	t.session = s
	go func() {
		sc := bufio.NewScanner(stdout)
		signaled := false
		for sc.Scan() {
			line := sc.Text()
			if line == "READY" && !signaled {
				close(s.ready)
				signaled = true
			} else {
				_, _ = s.Write([]byte(line + "\n"))
			}
		}
		s.err = cmd.Wait()
		close(s.done)
	}()
	writeResult := make(chan error, 1)
	go func() { _, e := input.Write(append(data, '\n')); writeResult <- e }()
	select {
	case e := <-writeResult:
		if e != nil {
			_ = input.Close()
			return e
		}
	case <-s.done:
		_ = input.Close()
		return fmt.Errorf("TUN helper failed: %v %s", s.err, s.lastLog())
	case <-time.After(90 * time.Second):
		_ = input.Close()
		return errors.New("TUN authorization timed out")
	}
	select {
	case <-s.ready:
		if !s.running() {
			return fmt.Errorf("TUN terminated during startup: %s", s.lastLog())
		}
		return nil
	case <-s.done:
		_ = input.Close()
		return fmt.Errorf("TUN helper failed: %v %s", s.err, s.lastLog())
	case <-time.After(90 * time.Second):
		_ = input.Close()
		return errors.New("TUN authorization or startup timed out; close any pending administrator prompt")
	}
}

func (t *TunManager) stopLocked() error {
	if t.session == nil {
		return nil
	}
	s := t.session
	wasRunning := s.running()
	_ = s.input.Close()
	select {
	case <-s.done:
		t.session = nil
		if s.err != nil && wasRunning {
			return s.err
		}
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("TUN helper did not exit; inspect the active connection before reconnecting")
	}
}
func (t *TunManager) Stop() error               { t.mu.Lock(); defer t.mu.Unlock(); return t.stopLocked() }
func (t *TunManager) CleanupStaleRoutes() error { return t.Stop() } // never delete routes owned by another VPN.
func (t *TunManager) IsRunning() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.session != nil && t.session.running()
}
func (t *TunManager) PollZeltunLogs() []string {
	t.mu.Lock()
	s := t.session
	t.mu.Unlock()
	if s == nil {
		return nil
	}
	s.logsMu.Lock()
	defer s.logsMu.Unlock()
	out := s.logs
	s.logs = nil
	return out
}
func (t *TunManager) GetZeltunStats() (ZeltunStats, bool) {
	if !t.IsRunning() {
		return ZeltunStats{}, false
	}
	read := func(name string) uint64 {
		b, _ := os.ReadFile("/sys/class/net/" + linuxtun.InterfaceName + "/statistics/" + name)
		v, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return v
	}
	return ZeltunStats{IsRunning: 1, RxBytes: read("rx_bytes"), TxBytes: read("tx_bytes"), DroppedPackets: read("rx_dropped") + read("tx_dropped")}, true
}
