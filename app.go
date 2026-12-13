package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"changeme/internal/core"
	"changeme/internal/multiproxy"
	"changeme/internal/storage"
	"changeme/internal/sysproxy"
	"changeme/internal/tun"
)

// AppService provides the primary backend services exposed to the Wails v3 frontend.
type AppService struct {
	ctx             context.Context
	mu              sync.RWMutex
	store           *storage.Store
	xrayMgr         *core.XrayManager
	nativeMgr       multiproxy.Manager
	nativeSession   bool
	tunMgr          *tun.TunManager
	connected       bool
	activeProfileID string
	activeMode      string
	app             *application.App
	watchCtx        context.Context
	watchCancel     context.CancelFunc
	updaterMu       sync.Mutex
	updaterCancel   context.CancelFunc
	updaterHours    int
	apiPort         int
	multiProxyMu    sync.Mutex
	multiProxies    map[string]*multiProxySession
}

func (a *AppService) statsAPIPort() int {
	if a.apiPort > 0 {
		return a.apiPort
	}
	return 10807
}

// NewAppService initializes a new AppService with storage and engine managers.
func NewAppService() *AppService {
	store, _ := storage.NewStore()
	return &AppService{
		store:        store,
		xrayMgr:      core.NewXrayManager(),
		tunMgr:       tun.NewTunManager(),
		multiProxies: make(map[string]*multiProxySession),
	}
}

// ServiceStartup initializes the service upon Wails application startup.
func (a *AppService) ServiceStartup(ctx context.Context, options application.ServiceOptions) error {
	a.ctx = ctx
	a.app = application.Get()
	a.log("Application started (Wails v3)")

	// Ensure wintun.dll is available on disk before cleaning stale TUN/Zeltun state
	_ = a.tunMgr.EnsureWintunDLL()
	if err := sysproxy.ClearProxy(); err != nil {
		a.log("Desktop proxy recovery pending: %v", err)
	}
	_ = a.tunMgr.CleanupStaleRoutes()

	// Apply auto-start and initial TUN options configuration
	initialSettings := a.store.GetSettings()
	if runtime.GOOS == "linux" && initialSettings.Mode != "core" && !isTunMode(initialSettings.Mode) && !isProxyMode(initialSettings.Mode) {
		initialSettings.Mode = "core"
	}

	_ = a.store.UpdateSettings(initialSettings)
	a.tunMgr.SetZeltunOptions(tunOptionsFromSettings(initialSettings))
	if initialSettings.AutoStart && a.app != nil && a.app.Autostart != nil {
		_ = a.app.Autostart.Enable()
	}

	go a.listenForKillSignals()
	go a.statsLoop()
	a.syncPeriodicUpdateChecker(initialSettings.AutoCheckUpdates, initialSettings.AutoCheckUpdateHours)
	return nil
}

// ServiceShutdown performs graceful cleanup of proxy and TUN routes upon exit.
func (a *AppService) ServiceShutdown() error {
	a.log("Shutting down - cleaning up proxies and TUN routes")
	a.syncPeriodicUpdateChecker(false, 0)
	_ = a.Disconnect()
	_ = a.stopAllMultiProxies()
	if a.store != nil {
		_ = a.store.Flush()
	}
	return nil
}

func (a *AppService) listenForKillSignals() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(c)

	select {
	case <-c:
		_ = a.Disconnect()
		_ = a.stopAllMultiProxies()
		if a.app != nil {
			a.app.Quit()
		}
	case <-a.ctx.Done():
		return
	}
}

func (a *AppService) log(format string, args ...any) {
	msg := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	if a.app != nil {
		a.app.Event.Emit("log:new", msg)
	}
}

func (a *AppService) statsLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var lastTraffic core.TrafficStats
	var lastTunStats tun.ZeltunStats
	hasLastTun := false

	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			if runtime.GOOS == "linux" {
				a.pruneStoppedMultiProxies()
			}
			a.mu.RLock()
			isConnected := a.connected
			a.mu.RUnlock()

			if !isConnected {
				lastTraffic = core.TrafficStats{}
				hasLastTun = false
				continue
			}

			if runtime.GOOS == "linux" {
				a.mu.Lock()
				if a.connected && ((isTunMode(a.activeMode) && !a.tunMgr.IsRunning()) || (a.nativeSession && !a.nativeMgr.IsRunning())) {
					a.log("Network engine stopped unexpectedly. Restoring connection state.")
					if err := a.disconnectLocked(); err != nil {
						a.log("Connection cleanup failed: %v", err)
					}
					a.mu.Unlock()
					continue
				}
				a.mu.Unlock()
			}
			// Drain native engine logs.
			for _, msg := range a.tunMgr.PollZeltunLogs() {
				log.Printf("[%s] %s", platformEngineName(tunOptionsFromSettings(a.store.GetSettings())), msg)
			}

			// Don't query gRPC or wake up WebView2 JS thread if window is hidden in tray
			if a.app != nil {
				if w, ok := a.app.Window.GetByName("main"); ok && !w.IsVisible() {
					continue
				}
			}

			a.mu.RLock()
			native := a.nativeSession
			a.mu.RUnlock()
			var stats core.TrafficStats
			var err error
			if native {
				stats, err = a.nativeMgr.Traffic()
			} else {
				stats, err = a.xrayMgr.QueryTrafficStats(a.statsAPIPort())
			}
			if err == nil && a.app != nil {
				if stats != lastTraffic {
					lastTraffic = stats
					a.app.Event.Emit("traffic:update", stats)
				}
			}
			if tunStats, ok := a.tunMgr.GetZeltunStats(); ok && a.app != nil {
				if !hasLastTun || tunStats != lastTunStats {
					lastTunStats = tunStats
					hasLastTun = true
					a.app.Event.Emit("tun:stats", tunStats)
				}
			}
		}
	}
}
