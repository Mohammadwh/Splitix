package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"changeme/internal/core"
	"changeme/internal/multiproxy"
	"changeme/internal/storage"
)

// GetProfiles returns all configured profiles.
func (a *AppService) GetProfiles() []storage.Profile {
	return a.store.GetProfiles()
}

// GetSubscriptions returns all subscriptions.
func (a *AppService) GetSubscriptions() []storage.Subscription {
	return a.store.GetSubscriptions()
}

// ImportFromClipboard parses one or more share links from text into stored profiles.
func (a *AppService) ImportFromClipboard(content string) (int, error) {
	profiles, err := multiproxy.ParseMixed(content, a.xrayMgr.ParseShareLinks)
	if err != nil {
		a.log("Failed to parse imported configurations")
		return 0, err
	}

	if err := a.store.AddProfiles(profiles); err != nil {
		return 0, err
	}

	a.log("Successfully imported %d profile(s)", len(profiles))
	return len(profiles), nil
}

// AddSubscription downloads remote subscription configurations and saves the extracted profiles.
func (a *AppService) AddSubscription(name string, subURL string) error {
	a.log("Fetching subscription...")

	req, err := http.NewRequest("GET", subURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "v2rayN/6.23")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.log("Subscription request failed: %v", err)
		return err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	profiles, err := multiproxy.ParseMixed(string(bodyBytes), a.xrayMgr.ParseShareLinks)
	if err != nil {
		return fmt.Errorf("failed to parse subscription profiles: %w", err)
	}

	subID := fmt.Sprintf("sub-%d", time.Now().UnixNano())
	for i := range profiles {
		profiles[i].SubscriptionID = subID
	}

	sub := storage.Subscription{
		ID:           subID,
		Name:         name,
		URL:          subURL,
		ProfileCount: len(profiles),
		UpdatedAt:    time.Now(),
	}

	if err := a.store.SaveSubscription(sub); err != nil {
		return err
	}
	if err := a.store.AddProfiles(profiles); err != nil {
		return err
	}

	a.log("Added subscription '%s' with %d profile(s)", name, len(profiles))
	return nil
}

// UpdateSubscription refreshes an existing subscription by ID.
func (a *AppService) UpdateSubscription(subID string) error {
	subs := a.store.GetSubscriptions()
	var target *storage.Subscription
	for _, s := range subs {
		if s.ID == subID {
			target = &s
			break
		}
	}
	if target == nil {
		return fmt.Errorf("subscription not found: %s", subID)
	}

	a.log("Updating subscription '%s'...", target.Name)

	req, err := http.NewRequest("GET", target.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "v2rayN/6.23")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.log("Subscription request failed: %v", err)
		return err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	profiles, err := multiproxy.ParseMixed(string(bodyBytes), a.xrayMgr.ParseShareLinks)
	if err != nil {
		return fmt.Errorf("failed to parse subscription profiles: %w", err)
	}

	_ = a.store.DeleteProfilesBySubscription(subID)

	for i := range profiles {
		profiles[i].SubscriptionID = subID
	}

	target.ProfileCount = len(profiles)
	target.UpdatedAt = time.Now()

	if err := a.store.SaveSubscription(*target); err != nil {
		return err
	}
	if err := a.store.AddProfiles(profiles); err != nil {
		return err
	}

	a.log("Updated subscription '%s' with %d profile(s)", target.Name, len(profiles))
	return nil
}

// UpdateAllSubscriptions updates all registered subscriptions sequentially.
func (a *AppService) UpdateAllSubscriptions() (int, error) {
	subs := a.store.GetSubscriptions()
	if len(subs) == 0 {
		return 0, nil
	}
	updatedCount := 0
	var lastErr error
	for _, s := range subs {
		if err := a.UpdateSubscription(s.ID); err != nil {
			a.log("Failed to update subscription %s: %v", s.Name, err)
			lastErr = err
		} else {
			updatedCount++
		}
	}
	if updatedCount == 0 && lastErr != nil {
		return 0, lastErr
	}
	return updatedCount, nil
}

// DeleteProfile removes a profile by its unique ID.
func (a *AppService) DeleteProfile(profileID string) error {
	a.multiProxyMu.Lock()
	_, running := a.multiProxies[profileID]
	a.multiProxyMu.Unlock()
	if running {
		if err := a.StopProfileProxy(profileID); err != nil {
			return err
		}
	}
	a.mu.RLock()
	primary := a.connected && a.activeProfileID == profileID
	a.mu.RUnlock()
	if primary {
		_ = a.Disconnect()
	}
	return a.store.DeleteProfile(profileID)
}

// DeleteSubscription removes a subscription and all associated profiles.
func (a *AppService) DeleteSubscription(subID string) error {
	for _, profile := range a.store.GetProfiles() {
		if profile.SubscriptionID != subID {
			continue
		}
		a.multiProxyMu.Lock()
		_, running := a.multiProxies[profile.ID]
		a.multiProxyMu.Unlock()
		if running {
			if err := a.StopProfileProxy(profile.ID); err != nil {
				return err
			}
		}
	}
	if err := a.store.DeleteProfilesBySubscription(subID); err != nil {
		return err
	}
	return a.store.DeleteSubscription(subID)
}

// UpdateProfile updates or creates a custom profile.
func (a *AppService) UpdateProfile(profile storage.Profile) error {
	a.multiProxyMu.Lock()
	_, runningMulti := a.multiProxies[profile.ID]
	a.multiProxyMu.Unlock()
	if runningMulti {
		return errors.New("stop this additional proxy before editing its profile")
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	native := multiproxy.IsNative(profile)
	if native {
		normalized, err := multiproxy.Normalize(profile)
		if err != nil {
			return err
		}
		profile = normalized
	}
	if a.connected && a.activeProfileID == profile.ID && (native || a.nativeSession) {
		if err := a.disconnectLocked(); err != nil {
			return err
		}
		a.log("Profile updated; reconnect to apply native engine changes.")
	}
	if profile.ID == "" {
		profile.ID = fmt.Sprintf("prof-%d", time.Now().UnixNano())
		profile.CreatedAt = time.Now()
	}
	if profile.Ping == 0 {
		profile.Ping = -1
	}

	if err := a.store.SaveProfile(profile); err != nil {
		return err
	}

	a.log("Profile '%s' (%s) saved successfully", profile.Name, profile.Protocol)

	if a.connected && a.activeProfileID == profile.ID {
		a.log("Active profile updated - reloading connection...")
		var bindIP string
		if a.activeMode == "tun" {
			if adapterInfo, err := a.tunMgr.GetPhysicalAdapterInfo(); err == nil && adapterInfo.LanIP != nil && !adapterInfo.LanIP.IsUnspecified() {
				bindIP = adapterInfo.LanIP.String()
			}
		}
		if cfgJSON, err := a.buildProfileConfig(&profile, bindIP); err == nil {
			_ = a.xrayMgr.Start(cfgJSON)
		}
	}

	return nil
}

// BuildCustomProfile constructs a validated Profile object from form parameters.
func (a *AppService) BuildCustomProfile(params core.CustomOutboundParams) (storage.Profile, error) {
	ob, err := core.BuildOutboundFromParams(params)
	if err != nil {
		return storage.Profile{}, err
	}

	obBytes, err := json.Marshal(ob)
	if err != nil {
		return storage.Profile{}, err
	}

	now := time.Now()
	tag := params.Name
	if tag == "" {
		tag = fmt.Sprintf("%s-custom", params.Protocol)
	}

	return storage.Profile{
		ID:           fmt.Sprintf("prof-%d", now.UnixNano()),
		Name:         tag,
		Protocol:     params.Protocol,
		Server:       params.Server,
		Port:         params.Port,
		RawLink:      "",
		OutboundJSON: string(obBytes),
		Ping:         -1,
		CreatedAt:    now,
	}, nil
}
