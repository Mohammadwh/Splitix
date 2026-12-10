//go:build linux

package multiproxy

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Per-process observer. Raw log records are bounded and discarded after parsing.
// We do not expose endpoint addresses, keys, credentials or raw engine output.
type privateVPNObservation struct {
	mu          sync.Mutex
	socks, http int
	ready       bool
	terminal    string
	partial     []byte
	dropLine    bool
}

// io.Writer: bounded, streaming, sanitized. No event from another endpoint or
// from an ordinary data-plane connection can promote the VPN to ready.
func (o *privateVPNObservation) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		k := bytes.IndexByte(p, '\n')
		complete := k >= 0
		if !complete {
			k = len(p)
		}
		if !o.dropLine {
			if len(o.partial)+k <= 16384 {
				o.partial = append(o.partial, p[:k]...)
			} else {
				o.partial = o.partial[:0]
				o.dropLine = true
			}
		}
		if complete {
			if !o.dropLine {
				o.consumeLine(string(o.partial))
			}
			o.partial = o.partial[:0]
			o.dropLine = false
			p = p[k+1:]
		} else {
			break
		}
	}
	return n, nil
}

var vpnANSI = regexp.MustCompile(`\x1b\[[0-9;]*m`)
var vpnLogHeader = regexp.MustCompile(`^(?:(?:[+-][0-9]{4} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:.]+) )?(INFO|WARN|ERROR|FATAL|DEBUG|TRACE)(?:\[[0-9.]+\])?[ \t]+$`)

func (o *privateVPNObservation) consumeLine(line string) {
	line = vpnANSI.ReplaceAllString(line, "")
	// sing-box 1.14 emits this exact endpoint-scoped INFO event following the
	// OpenVPN control-plane setup. Require the exact prefix, not arbitrary
	// occurrences of 'connected', HTTP success, or a process-start event.
	const marker = "endpoint/openvpn-client[splitix-remote]: "
	i := strings.Index(line, marker)
	if i < 0 || !vpnLogHeader.MatchString(line[:i]) {
		return
	}
	// Reject ordinary per-connection log entries (contain a request ID after
	// the log level) for positive events; only a message beginning with the
	// control-plane marker may advance readiness.
	msg := strings.TrimSpace(line[i+len(marker):])
	low := strings.ToLower(msg)
	if strings.Contains(line[:i], "INFO") && strings.HasPrefix(msg, "tunnel established to ") && (strings.HasSuffix(msg, " over udp") || strings.HasSuffix(msg, " over tcp")) {
		o.ready = true
		o.terminal = ""
		return
	}
	// Reset on explicit control-plane failure/restart. Do NOT classify an
	// arbitrary destination DNS lookup or TCP timeout as a failed tunnel.
	switch {
	case strings.HasPrefix(low, "authentication failed"), strings.HasPrefix(low, "auth_failed"), strings.HasPrefix(low, "authentication rejected"), strings.HasPrefix(low, "client terminated") && (strings.Contains(low, "auth_failed") || strings.Contains(low, "authentication failed") || strings.Contains(low, "authentication rejected")):
		o.ready = false
		o.terminal = "OpenVPN authentication rejected"
	case strings.HasPrefix(low, "client terminated") && (strings.Contains(low, "reconnect") || strings.Contains(low, "restart")):
		o.ready = false
		o.terminal = ""
	case strings.HasPrefix(low, "client terminated"), strings.HasPrefix(low, "tunnel terminated"), strings.HasPrefix(low, "tunnel closed"):
		o.ready = false
		o.terminal = "OpenVPN engine reported tunnel termination"
	case strings.HasPrefix(low, "reconnecting"), strings.HasPrefix(low, "restarting session"), strings.HasPrefix(low, "session restarted"), strings.HasPrefix(low, "tunnel disconnected"), strings.HasPrefix(low, "ping-restart"), strings.HasPrefix(low, "ping restart"), strings.HasPrefix(low, "session invalidated"), strings.HasPrefix(low, "tunnel lost"), strings.HasPrefix(low, "tunnel failed"), strings.HasPrefix(low, "session ended"), strings.HasPrefix(low, "write packet to device:"):
		o.ready = false
		o.terminal = ""
	}
}
func (o *privateVPNObservation) state() (bool, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ready, o.terminal
}

// PrivateVPNHealth checks the exact active Manager session. It never resolves a
// name or connects to a public address. Both listener probes are loopback only.
// Stop/restart closes the old done channel; stale sessions cannot pass.
func (m *Manager) PrivateVPNHealth(ctx context.Context) error {
	m.mu.Lock()
	o, done := m.privateHealth, m.done
	running := m.running()
	m.mu.Unlock()
	if o == nil || !running || done == nil {
		return errors.New("OpenVPN engine session is not running")
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return errors.New("OpenVPN tunnel readiness not confirmed; no public Internet test was used")
		case <-done:
			return errors.New("OpenVPN engine exited")
		default:
		}
		ready, terminal := o.state()
		if terminal != "" {
			return errors.New(terminal)
		}
		if ready && waitPort(o.socks) && waitPort(o.http) {
			m.mu.Lock()
			current := m.privateHealth == o && m.done == done && m.running()
			ready, terminal = o.state()
			m.mu.Unlock()
			if !current {
				return errors.New("OpenVPN session changed")
			}
			if terminal != "" {
				return errors.New(terminal)
			}
			if ready && ctx.Err() == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("OpenVPN tunnel readiness not confirmed; no public Internet test was used")
		case <-done:
			return errors.New("OpenVPN engine exited")
		case <-ticker.C:
		}
	}
}
