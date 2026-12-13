//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"changeme/internal/linuxtun"
)

func run() error {
	if os.Geteuid() != 0 {
		return errors.New("this helper requires administrator authorization through pkexec")
	}
	uid64, err := strconv.ParseUint(os.Getenv("PKEXEC_UID"), 10, 32)
	if err != nil || uid64 == 0 {
		return errors.New("missing authenticated desktop user")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	reader := bufio.NewReaderSize(os.Stdin, linuxtun.MaxRequest)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("read routing request: %w", err)
	}
	var req linuxtun.Request
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	if req.UID != uint32(uid64) {
		return errors.New("request UID does not match authenticated desktop user")
	}
	if err := req.Validate(); err != nil {
		return err
	}
	// EOF on the control pipe (including GUI crash) shuts down this session.
	go func() { _, _ = io.Copy(io.Discard, reader); cancel() }()
	lock, err := os.OpenFile("/run/splitix-tun.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another Splitix TUN session is running")
	}
	if _, err := net.InterfaceByName(linuxtun.InterfaceName); err == nil {
		return errors.New("splitix0 already exists; investigate stale or conflicting TUN before connecting")
	}
	if _, err := os.Stat(linuxtun.EnginePath); err != nil {
		return errors.New("install sing-box >= 1.14 from your distribution first")
	}
	var bypass []string
	proxies := req.Proxies
	if len(proxies) == 0 {
		proxies = []linuxtun.ProxyEndpoint{{ID: "default", Host: req.SocksHost, Port: req.SocksPort}}
	}
	for _, proxy := range proxies {
		if ip, _ := netip.ParseAddr(proxy.Host); ip.IsLoopback() {
			paths, e := linuxtun.LocalListenerPaths(req.UID, proxy.Port)
			if e != nil {
				return e
			}
			bypass = append(bypass, paths...)
		}
	}
	config, err := linuxtun.BuildConfig(req, bypass)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("/run", "splitix-session-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := dir + "/config.json"
	if err = os.WriteFile(path, config, 0600); err != nil {
		return err
	}
	// Execute only the distribution-installed binary with a constrained environment.
	mkCmd := func(args ...string) *exec.Cmd {
		c := exec.Command(linuxtun.EnginePath, args...)
		c.Dir = dir
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "LANG=C"}
		return c
	}
	check := mkCmd("check", "-c", path)
	check.Stdout = os.Stderr
	check.Stderr = os.Stderr
	if err := check.Run(); err != nil {
		return fmt.Errorf("sing-box config validation: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	cmd := mkCmd("run", "-c", path)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() error {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
			return nil
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			return errors.New("sing-box required forced shutdown; verify routes before reconnecting")
		}
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ready := false
	for !ready {
		select {
		case <-ctx.Done():
			return stop()
		case err := <-done:
			return fmt.Errorf("sing-box exited before readiness: %v", err)
		case <-timer.C:
			_ = stop()
			return errors.New("TUN interface did not become ready")
		case <-ticker.C:
			if iface, e := net.InterfaceByName(linuxtun.InterfaceName); e == nil && iface.Flags&net.FlagUp != 0 {
				// Give auto-route and nftables initialization time to finish.
				select {
				case <-ctx.Done():
					return stop()
				case e := <-done:
					return fmt.Errorf("sing-box exited during startup: %v", e)
				case <-time.After(700 * time.Millisecond):
				}
				if _, e = fmt.Fprintln(os.Stdout, "READY"); e != nil {
					_ = stop()
					return e
				}
				ready = true
			}
		}
	}
	select {
	case <-ctx.Done():
		return stop()
	case err := <-done:
		if err == nil {
			return errors.New("sing-box exited unexpectedly")
		}
		return err
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Splitix TUN:", err)
		os.Exit(1)
	}
}
