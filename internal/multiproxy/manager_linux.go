//go:build linux

package multiproxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"changeme/internal/core"
)

const EnginePath = "/usr/bin/sing-box"

type Manager struct {
	mu                     sync.Mutex
	cmd                    *exec.Cmd
	done                   chan struct{}
	dir, statsAddr, secret string
	lastUp, lastDown       int64
	lastAt                 time.Time
	privateHealth          *privateVPNObservation
}

func (m *Manager) IsRunning() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.running() }
func (m *Manager) running() bool {
	if m.cmd == nil {
		return false
	}
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}
func (m *Manager) Stop() error { m.mu.Lock(); defer m.mu.Unlock(); return m.stop() }
func (m *Manager) stop() error {
	if m.running() {
		_ = m.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-m.done:
		case <-time.After(3 * time.Second):
			_ = m.cmd.Process.Kill()
			select {
			case <-m.done:
			case <-time.After(2 * time.Second):
				return errors.New("native proxy process did not stop")
			}
		}
	}
	if m.dir != "" {
		_ = os.RemoveAll(m.dir)
	}
	m.privateHealth = nil
	m.cmd = nil
	m.done = nil
	m.dir = ""
	m.statsAddr = ""
	m.secret = ""
	m.lastAt = time.Time{}
	m.lastUp = 0
	m.lastDown = 0
	return nil
}
func canListen(port int) error {
	l, e := net.Listen("tcp", loopback(port))
	if e != nil {
		return fmt.Errorf("local proxy port %d is in use", port)
	}
	return l.Close()
}
func waitPort(port int) bool {
	c, e := net.DialTimeout("tcp", loopback(port), 200*time.Millisecond)
	if e != nil {
		return false
	}
	c.Close()
	return true
}

func (m *Manager) Start(raw string, socks, httpPort int, dns string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if os.Geteuid() == 0 {
		return errors.New("native proxy must run as an unprivileged user")
	}
	if e := m.stop(); e != nil {
		return e
	}
	if _, e := os.Stat(EnginePath); e != nil {
		return errors.New("sing-box 1.14+ is required at /usr/bin/sing-box")
	}
	if !validPort(socks) || !validPort(httpPort) || socks == httpPort {
		return errors.New("invalid local proxy ports")
	}
	if e := canListen(socks); e != nil {
		return e
	}
	if e := canListen(httpPort); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	version, e := exec.CommandContext(ctx, EnginePath, "version").Output()
	cancel()
	if e != nil {
		return errors.New("cannot read sing-box build capabilities")
	}
	tags := string(version)
	var profile map[string]any
	if json.Unmarshal([]byte(raw), &profile) != nil {
		return errors.New("invalid native JSON")
	}
	required := map[string]string{"openvpn-client": "with_openvpn", "openconnect": "with_openconnect", "wireguard": "with_wireguard", "hysteria2": "with_quic", "tuic": "with_quic"}[str(profile, "type")]
	if required != "" && !strings.Contains(tags, required) {
		return fmt.Errorf("installed sing-box lacks %s", required)
	}
	var addr, secret string
	if strings.Contains(tags, "with_clash_api") {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			return e
		}
		addr = l.Addr().String()
		l.Close()
		token := make([]byte, 32)
		if _, e = rand.Read(token); e != nil {
			return e
		}
		secret = hex.EncodeToString(token)
	}
	cfg, e := BuildConfig(raw, socks, httpPort, dns, addr, secret)
	if e != nil {
		return e
	}
	// Use a private, per-session directory; credentials are not logged or passed
	// in command line arguments. Prefer the per-user runtime directory.
	base := os.Getenv("XDG_RUNTIME_DIR")
	if fi, e := os.Stat(base); e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		base = ""
	}
	dir, e := os.MkdirTemp(base, "splitix-native-")
	if e != nil {
		return e
	}
	m.dir = dir
	success := false
	defer func() {
		if !success {
			_ = m.stop()
		}
	}()
	config := filepath.Join(dir, "config.json")
	if e = os.WriteFile(config, cfg, 0600); e != nil {
		return e
	}
	ctx, cancel = context.WithTimeout(context.Background(), 12*time.Second)
	e = exec.CommandContext(ctx, EnginePath, "check", "-c", config).Run()
	cancel()
	if e != nil {
		return errors.New("sing-box rejected the profile; verify supported options, keys and certificates")
	}
	cmd := exec.Command(EnginePath, "run", "-c", config)
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if str(profile, "type") == "openvpn-client" {
		m.privateHealth = &privateVPNObservation{socks: socks, http: httpPort}
		cmd.Stdout = m.privateHealth
		cmd.Stderr = m.privateHealth
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if e = cmd.Start(); e != nil {
		return errors.New("could not launch native proxy")
	}
	m.cmd = cmd
	m.done = make(chan struct{})
	done := m.done
	go func() { _ = cmd.Wait(); close(done) }()
	deadline := time.Now().Add(45 * time.Second)
	if m.privateHealth != nil {
		// The engine's default handshake window is one minute.
		deadline = time.Now().Add(75 * time.Second)
	}
	for time.Now().Before(deadline) {
		if m.privateHealth != nil {
			_, terminal := m.privateHealth.state()
			if terminal != "" {
				return errors.New(terminal)
			}
		}
		if !m.running() {
			return errors.New("native proxy exited before readiness; check server and authentication")
		}
		if waitPort(socks) && waitPort(httpPort) {
			if m.privateHealth != nil {
				ready, terminal := m.privateHealth.state()
				if terminal != "" {
					return errors.New(terminal)
				}
				if !ready {
					time.Sleep(100 * time.Millisecond)
					continue
				}
			}
			// For OpenVPN, require the endpoint-specific established event as well
			// as both listeners. Other protocols retain existing readiness checks.
			if !m.running() {
				return errors.New("native proxy exited")
			}
			m.statsAddr = addr
			m.secret = secret
			m.lastAt = time.Now()
			// The engine has loaded the configuration; do not retain its extra copy.
			_ = os.Remove(config)
			success = true
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	if m.privateHealth != nil {
		return errors.New("OpenVPN tunnel establishment not confirmed before timeout; no public Internet probe was used")
	}
	return errors.New("native proxy readiness timed out")
}

func (m *Manager) Traffic() (core.TrafficStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running() || m.statsAddr == "" {
		return core.TrafficStats{}, errors.New("native statistics unavailable")
	}
	client := &http.Client{Timeout: 700 * time.Millisecond, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, e := http.NewRequest("GET", "http://"+m.statsAddr+"/connections", nil)
	if e != nil {
		return core.TrafficStats{}, e
	}
	req.Header.Set("Authorization", "Bearer "+m.secret)
	resp, e := client.Do(req)
	if e != nil {
		return core.TrafficStats{}, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return core.TrafficStats{}, errors.New("native statistics unavailable")
	}
	var v struct {
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if e = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&v); e != nil {
		return core.TrafficStats{}, e
	}
	now := time.Now()
	seconds := now.Sub(m.lastAt).Seconds()
	s := core.TrafficStats{TotalUpload: v.UploadTotal, TotalDownload: v.DownloadTotal}
	if seconds > 0 && v.UploadTotal >= m.lastUp && v.DownloadTotal >= m.lastDown {
		s.UploadSpeed = int64(float64(v.UploadTotal-m.lastUp) / seconds)
		s.DownloadSpeed = int64(float64(v.DownloadTotal-m.lastDown) / seconds)
	}
	m.lastUp = v.UploadTotal
	m.lastDown = v.DownloadTotal
	m.lastAt = now
	return s, nil
}
