package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"changeme/internal/multiproxy"
	"changeme/internal/storage"
	"changeme/internal/tun"
)

func (a *AppService) measureProfilePing(p storage.Profile) int64 {
	// No unsolicited public requests through organization-only tunnels.
	if multiproxy.IsPrivateOpenVPN(p.OutboundJSON) {
		return -1
	}
	a.mu.RLock()
	active := a.connected && a.activeProfileID == p.ID
	port := a.store.GetSettings().SocksPort
	a.mu.RUnlock()
	if active {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if tun.CheckProxyInternet(ctx, "127.0.0.1", port) == nil {
			return max(int64(1), time.Since(start).Milliseconds())
		}
		return -1
	}
	// No TCP probe is a meaningful connection test for a UDP VPN or QUIC server.
	if multiproxy.IsNative(p) {
		return -1
	}
	if p.Server == "" || p.Port <= 0 {
		return -1
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(p.Server, strconv.Itoa(p.Port)), 4*time.Second)
	if err != nil {
		return -1
	}
	c.Close()
	return max(int64(1), time.Since(start).Milliseconds())
}
func (a *AppService) PingProfile(profileID string) (int64, error) {
	p := a.store.GetProfile(profileID)
	if p == nil {
		return -1, fmt.Errorf("profile not found")
	}
	ping := a.measureProfilePing(*p)
	_ = a.store.UpdateProfilePing(profileID, ping, true)
	if a.app != nil {
		a.app.Event.Emit("profile:ping", PingEvent{ID: profileID, Ping: ping})
	}
	return ping, nil
}
func (a *AppService) PingAllProfiles() map[string]int64 {
	profiles := a.store.GetProfiles()
	results := make(map[string]int64, len(profiles))
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 8)
	for _, p := range profiles {
		wg.Add(1)
		go func(prof storage.Profile) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ping := a.measureProfilePing(prof)
			_ = a.store.UpdateProfilePing(prof.ID, ping, false)
			if a.app != nil {
				a.app.Event.Emit("profile:ping", PingEvent{ID: prof.ID, Ping: ping})
			}
			mu.Lock()
			results[prof.ID] = ping
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	_ = a.store.Save()
	return results
}
