package main

import (
	"context"
	"fmt"
	"time"

	"changeme/internal/tun"
)

func (a *AppService) requireHealthyProxy(host string, port int, stage string) error {
	a.log("Checking HTTPS through SOCKS5 (%s)...", stage)
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	if err := tun.CheckProxyInternet(ctx, host, port); err != nil {
		a.log("Proxy health check failed (%s): %v", stage, err)
		return fmt.Errorf("proxy health check failed (%s): %w", stage, err)
	}
	a.log("Proxy health check passed (%s)", stage)
	return nil
}

// Select the health criterion explicitly for this connection, never by port alone.
// A private tunnel must be authenticated and ready, but need not reach the Internet.
func (a *AppService) checkConnectionHealth(ctx context.Context, mode, host string, port int, privateVPN bool) error {
	if privateVPN {
		return a.nativeMgr.PrivateVPNHealth(ctx)
	}
	if isProxyMode(mode) {
		return tun.CheckHTTPProxyInternet(ctx, host, port)
	}
	return tun.CheckProxyInternet(ctx, host, port)
}

func (a *AppService) requireConnectionHealth(host string, port int, stage string, privateVPN bool) error {
	if !privateVPN {
		return a.requireHealthyProxy(host, port, stage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	if err := a.nativeMgr.PrivateVPNHealth(ctx); err != nil {
		return fmt.Errorf("OpenVPN tunnel health (%s): %w", stage, err)
	}
	a.log("OpenVPN tunnel confirmed (%s); no Internet probe required", stage)
	return nil
}

// monitorProxyHealth is scoped to one connection; old sessions cannot disconnect
// a newer connection. Two failures are required to avoid reacting to a transient
// endpoint outage. Disconnect restores ordinary direct routing (not a kill switch).
func (a *AppService) monitorProxyHealth(ctx context.Context, mode, host string, port int, privateVPN bool) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	consecutive := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		checkCtx, cancel := context.WithTimeout(ctx, 24*time.Second)
		err := a.checkConnectionHealth(checkCtx, mode, host, port, privateVPN)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			consecutive = 0
			continue
		}
		consecutive++
		if consecutive < 2 {
			continue
		}
		a.mu.Lock()
		if ctx.Err() == nil && a.connected && (isTunMode(a.activeMode) || isProxyMode(a.activeMode) || a.nativeSession) {
			if privateVPN {
				a.log("OpenVPN tunnel health lost; disconnecting and restoring previous network settings: %v", err)
			} else {
				a.log("Proxy stopped passing HTTPS traffic; disconnecting and restoring previous network settings.")
			}
			if err := a.disconnectLocked(); err != nil {
				a.log("Network recovery failed: %v", err)
			}
		}
		a.mu.Unlock()
		return
	}
}
