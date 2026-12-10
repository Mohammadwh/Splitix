//go:build linux

package multiproxy

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestPrivateVPNControlEvents(t *testing.T) {
	o := &privateVPNObservation{}
	feed := func(s string) {
		t.Helper()
		if _, e := o.Write([]byte(s + "\n")); e != nil {
			t.Fatal(e)
		}
	}
	marker := "INFO[0001] endpoint/openvpn-client[splitix-remote]: "
	feed("INFO[0000] sing-box started")
	feed("INFO[0000] inbound/http[local-http]: tcp server started")
	feed("INFO[0000] endpoint/openvpn-client[other]: tunnel established to 127.0.0.1:1194 over udp")
	feed(marker + "outbound connection to tunnel established to 127.0.0.1:1194 over udp")
	if ok, _ := o.state(); ok {
		t.Fatal("process/listener/other endpoint log counted as tunnel readiness")
	}
	// A partial record must not establish the tunnel until the whole line arrives.
	_, _ = o.Write([]byte(marker + "tunnel established to 127.0.0.1:"))
	if ok, _ := o.state(); ok {
		t.Fatal("partial log accepted")
	}
	feed("1194 over udp")
	if ok, err := o.state(); !ok || err != "" {
		t.Fatal("expected authenticated tunnel event")
	}
	feed("ERROR[0002] [111 1s] dns: exchange failed: i/o timeout")
	feed("ERROR[0002] [112 1s] endpoint/openvpn-client[splitix-remote]: connection to test.invalid: timeout")
	if ok, _ := o.state(); !ok {
		t.Fatal("destination failure incorrectly marked tunnel down")
	}
	feed("WARN[0003] endpoint/openvpn-client[splitix-remote]: restarting session")
	if ok, _ := o.state(); ok {
		t.Fatal("stale readiness after restart")
	}
	feed(marker + "tunnel established to 127.0.0.1:1194 over tcp")
	feed("ERROR[0004] endpoint/openvpn-client[splitix-remote]: client terminated: test")
	if ok, err := o.state(); ok || err == "" {
		t.Fatal("termination not reported")
	}
	feed(marker + "tunnel established to 127.0.0.1:1194 over udp")
	feed("ERROR[0005] endpoint/openvpn-client[splitix-remote]: authentication failed")
	if ok, err := o.state(); ok || err != "OpenVPN authentication rejected" {
		t.Fatal("authentication failure not reported")
	}
}
func TestPrivateVPNEventBounds(t *testing.T) {
	o := &privateVPNObservation{}
	_, _ = o.Write([]byte(strings.Repeat("a", 20000) + "INFO endpoint/openvpn-client[splitix-remote]: tunnel established to 127.0.0.1:1194 over udp\n"))
	if ok, _ := o.state(); ok || len(o.partial) > 16384 {
		t.Fatal("oversized event incorrectly accepted")
	}

}
func TestPrivateVPNTypePolicy(t *testing.T) {
	if !IsPrivateOpenVPN(`{"type":"openvpn-client"}`) || IsPrivateOpenVPN(`{"type":"wireguard"}`) || IsPrivateOpenVPN(`{"protocol":"vless"}`) || IsPrivateOpenVPN("bad") {
		t.Fatal("incorrect policy selection")
	}
}
func TestPrivateVPNManagerReadiness(t *testing.T) {
	var m Manager
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if m.PrivateVPNHealth(ctx) == nil {
		t.Fatal("missing session accepted")
	}
	s, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	h, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	cmd := exec.Command("sleep", "10")
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { _ = cmd.Process.Kill(); <-done }()
	o := &privateVPNObservation{socks: s.Addr().(*net.TCPAddr).Port, http: h.Addr().(*net.TCPAddr).Port}
	m.cmd = cmd
	m.done = done
	m.privateHealth = o
	short, finish := context.WithTimeout(context.Background(), time.Millisecond)
	if m.PrivateVPNHealth(short) == nil {
		finish()
		t.Fatal("listeners + process alone accepted")
	}
	finish()
	_, _ = o.Write([]byte("INFO[0001] endpoint/openvpn-client[splitix-remote]: tunnel established to 127.0.0.1:1194 over udp\n"))
	if e = m.PrivateVPNHealth(ctx); e != nil {
		t.Fatal(e)
	}
	_, _ = o.Write([]byte("WARN[0002] endpoint/openvpn-client[splitix-remote]: reconnecting\n"))
	short, finish = context.WithTimeout(context.Background(), time.Millisecond)
	if m.PrivateVPNHealth(short) == nil {
		finish()
		t.Fatal("reconnecting session accepted")
	}
	finish()
	_, _ = o.Write([]byte("INFO[0003] endpoint/openvpn-client[splitix-remote]: tunnel established to 127.0.0.1:1194 over udp\n"))
	if e = m.PrivateVPNHealth(ctx); e != nil {
		t.Fatal(e)
	}
	_ = cmd.Process.Kill()
	<-done
	if m.PrivateVPNHealth(ctx) == nil {
		t.Fatal("dead process accepted")
	}
}
