import React, {
  useState,
  useEffect,
  useMemo,
  useRef,
  useCallback,
  startTransition,
} from 'react';
import { Events, Clipboard } from '@wailsio/runtime';
import { AppService } from '../bindings/changeme';
import type { Profile, Settings, Subscription } from '../bindings/changeme/internal/storage/models';
import type { ProcessAppInfo } from '../bindings/changeme/internal/tun/models';
import type { UpdateInfo } from '../bindings/changeme/models';

import { toast, Toaster } from './Toaster';
import { loading, LoadingOverlay } from './LoadingOverlay';
import { confirmDialog, ConfirmModal } from './ConfirmModal';

import { Sidebar } from './components/layout/Sidebar';
import { TitleBar } from './components/layout/TitleBar';
import { ConnectTab } from './components/tabs/ConnectTab';
import { ConfigsTab } from './components/tabs/ConfigsTab';
import { SplitTab } from './components/tabs/SplitTab';
import { ProxiesTab } from './components/tabs/ProxiesTab';
import { TunSettingsTab } from './components/tabs/TunSettingsTab';
import { SocksTab } from './components/tabs/SocksTab';
import { SettingsTab } from './components/tabs/SettingsTab';

import { SubscriptionModal } from './components/modals/SubscriptionModal';
import { ImportModal } from './components/modals/ImportModal';
import { ConfigEditModal } from './components/modals/ConfigEditModal';
import { RunningAppsModal } from './components/modals/RunningAppsModal';
import { UpdatePromptModal } from './components/modals/UpdatePromptModal';

import { parseProfileToForm, buildOutboundFromForm, isNativeProfileJSON } from './utils/profileParser';
import type { AppTab, ConfigFormState, DnsPreset, RouteTarget, RunningProxyInfo } from './types';

// Surface a possible login retry after a failed explicit connection attempt.
// A failed connect may also indicate a network/server problem; do not diagnose
// a bad password from a generic proxy health error or retry automatically.
async function connectWithLoginRetry(...args: Parameters<typeof AppService.Connect>) {
  try {
    return await AppService.Connect(...args);
  } catch (err) {
    if (args[0] && args[1] !== 'upstream') {
      window.dispatchEvent(new CustomEvent('splitix:openvpn-login-retry', { detail: { profileId: args[0] } }));
    }
    throw err;
  }
}

interface KeepAlivePaneProps {
  isActive: boolean;
  children: React.ReactNode;
}

/**
 * Keeps visited tab DOM & Blink LayoutTree mounted off-layer with strict
 * containment, inert isolation when inactive (blocking background Tab focus),
 * and GPU-only opacity/transform enter & exit animations.
 */
const KeepAlivePane = React.memo<KeepAlivePaneProps>(
  ({ isActive, children }) => {
    const paneRef = React.useRef<HTMLDivElement>(null);

    React.useLayoutEffect(() => {
      const el = paneRef.current;
      if (el) {
        el.inert = !isActive;
      }
    }, [isActive]);

    return (
      <div
        ref={paneRef}
        className={isActive ? 'tab-pane tab-pane-active' : 'tab-pane tab-pane-inactive'}
        aria-hidden={!isActive}
      >
        {children}
      </div>
    );
  },
  (prev, next) => !prev.isActive && !next.isActive
);
KeepAlivePane.displayName = 'KeepAlivePane';

const PREWARM_TABS: AppTab[] = ['configs', 'proxies', 'split', 'tun_settings', 'socks', 'app_settings'];

function normalizeRouteTarget(value: unknown, fallback: RouteTarget = 'proxy:default'): RouteTarget {
  if (value === 'direct') return 'direct';
  if (value === 'vpn') return 'proxy:default';
  if (typeof value === 'string' && value.startsWith('proxy:') && value.length > 6) return value as RouteTarget;
  return fallback;
}

function defaultProxyTarget(proxies: RunningProxyInfo[] = []): RouteTarget {
  const preferred = proxies.find((p) => p.isDefault) || proxies[0];
  return preferred ? ('proxy:' + preferred.id) as RouteTarget : 'direct';
}

function defaultAppRoute(gateway: RouteTarget, proxies: RunningProxyInfo[] = []): RouteTarget {
  return gateway === 'direct' ? defaultProxyTarget(proxies) : 'direct';
}

/**
 * Main application coordinator component.
 * Manages core state, bindings, lifecycle events, and modal orchestration.
 */
export default function App() {
  // Navigation: 6 Focused Tabs (Connect renders first; remaining tabs pre-warm cleanly during idle slices)
  const [selectedTab, setSelectedTab] = useState<AppTab>('connect');
  const [visitedTabs, setVisitedTabs] = useState<Record<AppTab, boolean>>({
    connect: true,
    configs: false,
    proxies: false,
    split: false,
    tun_settings: false,
    socks: false,
    app_settings: false,
  });

  const handleSelectTab = useCallback((tab: AppTab) => {
    setSelectedTab(tab);
    setVisitedTabs((prev) => (prev[tab] ? prev : { ...prev, [tab]: true }));
  }, []);

  // Staggered idle pre-warming mounts inactive tabs after first paint so even the very first tab switch is instant
  useEffect(() => {
    let cancelled = false;
    let idx = 0;
    let timerId: number | null = null;
    let idleId: number | null = null;
    const ric = (window as any).requestIdleCallback as
      | ((cb: () => void, opts?: { timeout: number }) => number)
      | undefined;
    const cic = (window as any).cancelIdleCallback as ((id: number) => void) | undefined;

    const scheduleNext = (delayMs: number) => {
      if (cancelled || idx >= PREWARM_TABS.length) return;
      timerId = window.setTimeout(() => {
        timerId = null;
        if (cancelled || idx >= PREWARM_TABS.length) return;

        const mountOne = () => {
          if (cancelled || idx >= PREWARM_TABS.length) return;
          const nextTab = PREWARM_TABS[idx++];
          startTransition(() => {
            setVisitedTabs((prev) => (prev[nextTab] ? prev : { ...prev, [nextTab]: true }));
          });
          scheduleNext(110);
        };

        if (ric) {
          idleId = ric(
            () => {
              idleId = null;
              mountOne();
            },
            { timeout: 250 }
          );
        } else {
          mountOne();
        }
      }, delayMs);
    };

    scheduleNext(140);

    return () => {
      cancelled = true;
      if (timerId !== null) clearTimeout(timerId);
      if (idleId !== null && cic) cic(idleId);
    };
  }, []);

  // Application State
  const [connected, setConnected] = useState<boolean>(false);
  const [connecting, setConnecting] = useState(false);
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [activeProfileId, setActiveProfileId] = useState<string>('');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [mode, setMode] = useState<string>('core');
  const [coreVersion, setCoreVersion] = useState<string>('');
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [runningProxies, setRunningProxies] = useState<RunningProxyInfo[]>([]);
  const [proxyBusyId, setProxyBusyId] = useState<string | null>(null);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [settings, setSettings] = useState<Settings>({
    mode: 'core',
    socksPort: 10808,
    httpPort: 10809,
    upstreamHost: '127.0.0.1',
    upstreamPort: 10808,
    selectedProfileId: '',
    autoConnect: false,
    autoStart: false,
    autoCheckUpdates: false,
    autoCheckUpdatesConfigured: true,
    autoCheckUpdateHours: 4,
    dnsProvider: 'cloudflare',
    primaryDns: '1.1.1.1',
    secondaryDns: '1.0.0.1',
    splitTunnelMode: 'all',
    splitTunnelApps: [],
    tunConfigured: true,
    tunConfigVersion: 2,
    tunEngine: 'zeltun',
    tunMtu: 1500,
    zeltunBlockQuic: true,
    zeltunMssClamp: false,
    zeltunTcpMss: 1360,
    zeltunSniSniff: false,
    zeltunBypassLan: true,
    zeltunGamingQos: true,
    zeltunCleanDns: true,
    zeltunStrictLeak: false,
    zeltunEnableNrpt: true,
    zeltunBlockIpv6: true,
    zeltunUdpTimeoutSec: 120,
    zeltunRingMb: 4,
  });

  const [dnsProvider, setDnsProvider] = useState<string>('cloudflare');
  const [primaryDns, setPrimaryDns] = useState<string>('1.1.1.1');
  const [secondaryDns, setSecondaryDns] = useState<string>('1.0.0.1');

  const [searchQuery, setSearchQuery] = useState<string>('');
  const [pingingMap, setPingingMap] = useState<Record<string, boolean>>({});
  const [pingingAll, setPingingAll] = useState<boolean>(false);

  // Modals State
  const [showSubModal, setShowSubModal] = useState<boolean>(false);
  const [subName, setSubName] = useState<string>('');
  const [subUrl, setSubUrl] = useState<string>('');
  const [subLoading, setSubLoading] = useState<boolean>(false);
  const [subError, setSubError] = useState<string>('');

  const [showImportModal, setShowImportModal] = useState<boolean>(false);
  const [importText, setImportText] = useState<string>('');
  const [importLoading, setImportLoading] = useState<boolean>(false);
  const [importError, setImportError] = useState<string>('');
  const [showQuickPicker, setShowQuickPicker] = useState<boolean>(false);

  // Auto-Update Modal State
  const [showUpdateModal, setShowUpdateModal] = useState<boolean>(false);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateInfo | null>(null);

  // Segmented Config View Mode: 'all' | 'subs' | 'manual'
  const [configViewMode, setConfigViewMode] = useState<'all' | 'subs' | 'manual'>('all');
  const [updatingSubs, setUpdatingSubs] = useState<boolean>(false);
  const [updatingSubId, setUpdatingSubId] = useState<string | null>(null);
  const hasAutoUpdatedSubs = useRef(false);

  // Config Editor / Custom Node Modal State
  const [showEditModal, setShowEditModal] = useState<boolean>(false);
  const [isNewConfig, setIsNewConfig] = useState<boolean>(false);
  const [editTab, setEditTab] = useState<'form' | 'json'>('form');
  const [editForm, setEditForm] = useState<ConfigFormState>({
    id: '',
    name: 'Custom Node',
    protocol: 'vless',
    server: '',
    port: 443,
    uuid: '',
    password: '',
    method: 'aes-256-gcm',
    flow: 'none',
    network: 'tcp',
    security: 'reality',
    serverName: '',
    path: '',
    hostHeader: '',
    fingerprint: 'chrome',
    publicKey: '',
    shortId: '',
    spiderX: '',
    rawJson: '',
  });
  const [editSaving, setEditSaving] = useState<boolean>(false);
  const [editError, setEditError] = useState<string>('');

  // Split Tunneling & Running Apps Modal State
  const [showRunningAppsModal, setShowRunningAppsModal] = useState<boolean>(false);
  const [runningApps, setRunningApps] = useState<ProcessAppInfo[]>([]);
  const [runningAppsLoading, setRunningAppsLoading] = useState<boolean>(false);
  const [appSearchQuery, setAppSearchQuery] = useState<string>('');

  // Visual Flow Graph State
  const [systemGateway, setSystemGateway] = useState<RouteTarget>(() => normalizeRouteTarget(localStorage.getItem('split_system_gateway')));

  const [appRoutes, setAppRoutes] = useState<Record<string, RouteTarget>>(() => {
    try {
      const saved = localStorage.getItem('split_app_routes');
      const parsed = saved ? JSON.parse(saved) as Record<string, unknown> : {};
      return Object.fromEntries(Object.entries(parsed).map(([app, target]) => [app, normalizeRouteTarget(target)]));
    } catch (_) {
      return {};
    }
  });

  // Live refs keep memoized callbacks stable without recreating closures on unrelated root renders
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const connectedRef = useRef(connected);
  connectedRef.current = connected;
  const activeProfileIdRef = useRef(activeProfileId);
  activeProfileIdRef.current = activeProfileId;
  const selectedProfileIdRef = useRef(selectedProfileId);
  selectedProfileIdRef.current = selectedProfileId;
  const modeRef = useRef(mode);
  modeRef.current = mode;
  const profilesRef = useRef(profiles);
  profilesRef.current = profiles;
  const subscriptionsRef = useRef(subscriptions);
  subscriptionsRef.current = subscriptions;
  const systemGatewayRef = useRef(systemGateway);
  systemGatewayRef.current = systemGateway;
  const appRoutesRef = useRef(appRoutes);
  appRoutesRef.current = appRoutes;
  const primaryDnsRef = useRef(primaryDns);
  primaryDnsRef.current = primaryDns;
  const secondaryDnsRef = useRef(secondaryDns);
  secondaryDnsRef.current = secondaryDns;
  const updatingSubsRef = useRef(updatingSubs);
  updatingSubsRef.current = updatingSubs;
  const updatingSubIdRef = useRef(updatingSubId);
  updatingSubIdRef.current = updatingSubId;
  const lastRoutesJsonRef = useRef<string>(JSON.stringify(appRoutes));
  const desiredVpnTargetRef = useRef<{
    connected: boolean;
    profileId: string;
    mode: string;
  } | null>(null);
  const vpnSyncRunningRef = useRef<boolean>(false);

  // Fetch initial state in parallel so React commits once instead of across 3 IPC waterfalls
  const refreshData = useCallback(async (): Promise<Subscription[]> => {
    try {
      const [state, pList, sList, proxyList] = await Promise.all([
        AppService.GetState(),
        AppService.GetProfiles(),
        AppService.GetSubscriptions(),
        AppService.GetRunningProxies(),
      ]);

      const safeProfiles = pList || [];
      const safeSubs = sList || [];
      const nextMode = (state.connected ? state.activeMode : state.settings?.mode) || 'core';

      if (!vpnSyncRunningRef.current) {
        connectedRef.current = state.connected;
        activeProfileIdRef.current = state.activeProfileId;
        modeRef.current = nextMode;
        setConnected((prev) => (prev === state.connected ? prev : state.connected));
        setConnectedAt((prev) => (state.connected ? prev ?? Date.now() : null));
        setActiveProfileId((prev) =>
          prev === state.activeProfileId ? prev : state.activeProfileId
        );
        setMode((prev) => (prev === nextMode ? prev : nextMode));
      }
      setCoreVersion((prev) => (prev === state.coreVersion ? prev : state.coreVersion));
      setRunningProxies((proxyList || []) as RunningProxyInfo[]);

      if (state.settings) {
        settingsRef.current = state.settings;
        setSettings(state.settings);
        const nextProvider = state.settings.dnsProvider || 'cloudflare';
        const nextPrimary = state.settings.primaryDns || '1.1.1.1';
        const nextSecondary = state.settings.secondaryDns || '1.0.0.1';
        setDnsProvider((prev) => (prev === nextProvider ? prev : nextProvider));
        setPrimaryDns((prev) => (prev === nextPrimary ? prev : nextPrimary));
        setSecondaryDns((prev) => (prev === nextSecondary ? prev : nextSecondary));
        if (!selectedProfileIdRef.current && state.settings.selectedProfileId) {
          const nextSel = state.settings.selectedProfileId;
          selectedProfileIdRef.current = nextSel;
          setSelectedProfileId((prev) => (prev === nextSel ? prev : nextSel));
        }

        // Restore or synchronize visual split tunneling state
        const savedSys =
          state.settings.splitSystemGateway || localStorage.getItem('split_system_gateway');
        const savedRoutesStr =
          state.settings.splitAppRoutes || localStorage.getItem('split_app_routes');
        let currentRoutes: Record<string, RouteTarget> = {};
        try {
          if (savedRoutesStr) {
            const parsed = JSON.parse(savedRoutesStr) as Record<string, unknown>;
            currentRoutes = Object.fromEntries(Object.entries(parsed).map(([app, target]) => [app, normalizeRouteTarget(target)]));
          }
        } catch (_) {}

        const fallbackGateway: RouteTarget = state.settings.splitTunnelMode === 'whitelist' ? 'direct' : 'proxy:default';
        const effectiveSys = normalizeRouteTarget(savedSys, fallbackGateway);

        const appsList = state.settings.splitTunnelApps || [];
        appsList.forEach((a) => {
          if (!currentRoutes[a]) currentRoutes[a] = defaultAppRoute(effectiveSys, (proxyList || []) as RunningProxyInfo[]);
        });

        // Clean up any routes that are no longer in appsList
        const appsSet = new Set(appsList);
        Object.keys(currentRoutes).forEach((k) => {
          if (!appsSet.has(k)) {
            delete currentRoutes[k];
          }
        });

        const nextRoutesJson = JSON.stringify(currentRoutes);
        if (systemGatewayRef.current !== effectiveSys) {
          systemGatewayRef.current = effectiveSys;
          setSystemGateway(effectiveSys);
        }
        if (lastRoutesJsonRef.current !== nextRoutesJson) {
          lastRoutesJsonRef.current = nextRoutesJson;
          appRoutesRef.current = currentRoutes;
          setAppRoutes(currentRoutes);
          localStorage.setItem('split_app_routes', nextRoutesJson);
        }
        localStorage.setItem('split_system_gateway', effectiveSys);
      }

      profilesRef.current = safeProfiles;
      setProfiles(safeProfiles);
      const selectedStillExists =
        !!selectedProfileIdRef.current &&
        safeProfiles.some((p) => p.id === selectedProfileIdRef.current);
      if (!selectedStillExists) {
        const fallbackId =
          (state.settings?.selectedProfileId &&
          safeProfiles.some((p) => p.id === state.settings?.selectedProfileId)
            ? state.settings.selectedProfileId
            : safeProfiles[0]?.id) || '';
        selectedProfileIdRef.current = fallbackId;
        setSelectedProfileId((prev) => (prev === fallbackId ? prev : fallbackId));
      }

      subscriptionsRef.current = safeSubs;
      setSubscriptions(safeSubs);
      return safeSubs;
    } catch (err) {
      console.error('Failed to load state:', err);
      return [];
    }
  }, []);

  useEffect(() => {
    let subAutoUpdateTimer: number | null = null;

    refreshData().then((initialSubs) => {
      // Defer background subscription sync until startup & idle tab pre-warming settle
      if (!hasAutoUpdatedSubs.current && initialSubs.length > 0) {
        subAutoUpdateTimer = window.setTimeout(async () => {
          if (hasAutoUpdatedSubs.current || updatingSubsRef.current) return;
          hasAutoUpdatedSubs.current = true;
          try {
            toast.info(
              'Updating Subscriptions',
              `Auto-syncing ${initialSubs.length} subscription(s)...`
            );
            const count = await AppService.UpdateAllSubscriptions();
            await refreshData();
            toast.success(
              'Subscriptions Updated',
              `Successfully updated ${count} subscription(s).`
            );
          } catch (err: any) {
            console.error('Auto subscription update failed:', err);
          }
        }, 4500);
      }
    });

    // Non-intrusive background update check on app launch (staggered after subscription sync)
    const updateCheckTimer = setTimeout(async () => {
      try {
        const info = await AppService.CheckForUpdates();
        if (info && info.available) {
          const skipped = localStorage.getItem('splitix_skip_update_version');
          if (skipped !== info.version) {
            setAvailableUpdate(info);
            setShowUpdateModal(true);
          }
        }
      } catch (err) {
        console.debug('Background update check skipped/failed:', err);
      }
    }, 6500);

    // Event listeners
    const unbindPing = Events.On('profile:ping', (event: any) => {
      if (event && event.data) {
        const { id, ping } = event.data;
        setProfiles((prev) => prev.map((p) => (p.id === id ? { ...p, ping } : p)));
        setPingingMap((prev) => ({ ...prev, [id]: false }));
      }
    });

    // Keep Split Tunnel gateways in sync immediately when an additional proxy starts/stops.
    const unbindProxyList = Events.On('proxy:list', (event: any) => {
      const list = event?.data;
      if (Array.isArray(list)) setRunningProxies(list as RunningProxyInfo[]);
    });

    const unbindVpnStatus = Events.On('vpn:status', (event: any) => {
      if (event && event.data) {
        // Ignore intermediate status events while a coalesced Connect/Disconnect loop owns state
        if (vpnSyncRunningRef.current) return;
        const status = event.data;
        const nextConnected = Boolean(status.connected);
        connectedRef.current = nextConnected;
        setConnected(nextConnected);
        setConnectedAt((prev) => (nextConnected ? prev ?? Date.now() : null));
        if (status.activeProfileId) {
          activeProfileIdRef.current = status.activeProfileId;
          selectedProfileIdRef.current = status.activeProfileId;
          setActiveProfileId(status.activeProfileId);
          setSelectedProfileId(status.activeProfileId);
        } else if (!nextConnected) {
          activeProfileIdRef.current = '';
          setActiveProfileId('');
        }
        if (status.activeMode) {
          modeRef.current = status.activeMode;
          setMode(status.activeMode);
        }
      }
    });

    const unbindUpdate = Events.On('splitix:update-available', (event: any) => {
      const info = event?.data as UpdateInfo | undefined;
      if (info?.available && localStorage.getItem('splitix_skip_update_version') !== info.version) {
        setAvailableUpdate(info);
        setShowUpdateModal(true);
      }
    });

    return () => {
      if (subAutoUpdateTimer !== null) clearTimeout(subAutoUpdateTimer);
      clearTimeout(updateCheckTimer);
      unbindPing();
      unbindProxyList();
      unbindVpnStatus();
      unbindUpdate();
    };
  }, [refreshData]);

  const handleUpdateSettings = useCallback(async (patch: Partial<Settings>): Promise<boolean> => {
    const prev = settingsRef.current;
    const next: Settings = { ...prev, ...patch, tunConfigured: true, tunConfigVersion: 2 };
    settingsRef.current = next;
    setSettings(next);
    try {
      await AppService.SaveSettings(next);
      return true;
    } catch (err: any) {
      settingsRef.current = prev;
      setSettings(prev);
      toast.error('Failed to Save Settings', err?.message || String(err));
      return false;
    }
  }, []);

  // Keyboard navigation shortcuts [1] [2] [3] [4] [5] [6]
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (['INPUT', 'TEXTAREA'].includes((e.target as HTMLElement)?.tagName)) return;
      if (e.key === '1') handleSelectTab('connect');
      if (e.key === '2') handleSelectTab('configs');
      if (e.key === '3') handleSelectTab('split');
      if (e.key === '4') handleSelectTab('socks');
      if (e.key === '5') handleSelectTab('tun_settings');
      if (e.key === '6') handleSelectTab('app_settings');
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [handleSelectTab]);

  // Coalescing single-flight reconciler prevents rapid Connect/Disconnect clicks from queuing out-of-order RPCs
  const enqueueVpnTarget = useCallback(
    async (target: { connected: boolean; profileId: string; mode: string }) => {
      desiredVpnTargetRef.current = target;
      if (vpnSyncRunningRef.current) {
        return;
      }

      vpnSyncRunningRef.current = true;
      setConnecting(true);
      try {
        while (desiredVpnTargetRef.current !== null) {
          const next = desiredVpnTargetRef.current;
          desiredVpnTargetRef.current = null;

          if (next.connected) {
            try {
              await connectWithLoginRetry(next.profileId, next.mode);
            } catch (err: any) {
              if (desiredVpnTargetRef.current === null) {
                connectedRef.current = false;
                activeProfileIdRef.current = '';
                setConnected(false);
                setConnectedAt(null);
                setActiveProfileId('');
                toast.error('Connection Failed', err?.message || String(err));
              }
            }
          } else {
            try {
              await AppService.Disconnect();
            } catch (err: any) {
              if (desiredVpnTargetRef.current === null) {
                toast.error('Disconnect Error', err?.message || String(err));
              }
            }
          }
        }
      } finally {
        vpnSyncRunningRef.current = false;
        await refreshData();
        setConnecting(false);
      }
    },
    [refreshData]
  );

  // Optimistic Zero-Lag Connect Toggle
  const handleToggleConnect = useCallback(() => {
    if (vpnSyncRunningRef.current) return;
    const currentMode = modeRef.current;
    const currentlyConnected = connectedRef.current;
    const isUpstream = currentMode === 'upstream';
    const targetId = isUpstream
      ? ''
      : selectedProfileIdRef.current || profilesRef.current[0]?.id || '';

    if (!isUpstream && !targetId && !currentlyConnected) {
      toast.error('No Config Selected', 'Please select or add a configuration profile first.');
      return;
    }

    const nextState = !currentlyConnected;

    void enqueueVpnTarget({
      connected: nextState,
      profileId: targetId,
      mode: currentMode,
    });
  }, [enqueueVpnTarget]);

  const handleSelectQuickProfile = useCallback(
    (id: string) => {
      selectedProfileIdRef.current = id;
      setSelectedProfileId(id);
      setShowQuickPicker(false);
      if (connectedRef.current) {
        activeProfileIdRef.current = id;
        setActiveProfileId(id);
        void enqueueVpnTarget({
          connected: true,
          profileId: id,
          mode: modeRef.current,
        });
      }
    },
    [enqueueVpnTarget]
  );

  const handleSelectConfigProfile = useCallback((id: string) => {
    selectedProfileIdRef.current = id;
    setSelectedProfileId(id);
  }, []);

  const handleOpenSubModal = useCallback(() => {
    setShowSubModal(true);
  }, []);

  // Change routing mode
  const handleModeChange = useCallback(
    async (newMode: string) => {
      if (vpnSyncRunningRef.current) return;
      if (!['core','tun','upstream','proxy','system_proxy'].includes(newMode)) return;
      if (newMode === 'system_proxy' && modeRef.current !== 'system_proxy') {
        const ok = await confirmDialog.ask({title: 'Enable System Proxy?', message: 'This will change your desktop proxy settings for supported applications. Use ordinary Proxy mode if you only want manually selected apps to use Splitix.', confirmText: 'Use System Proxy', cancelText: 'Cancel', icon: 'warning'});
        if (!ok || vpnSyncRunningRef.current) return;
      }
      modeRef.current = newMode;
      setMode(newMode);
      const updated: Settings = { ...settingsRef.current, mode: newMode };
      settingsRef.current = updated;
      setSettings(updated);
      AppService.SaveSettings(updated).catch((err:any) => { toast.error('Settings error', err?.message || String(err)); void refreshData(); });

      const modeLabels: Record<string, { title: string; desc: string }> = {
        tun: { title: 'TUN Mode Selected', desc: 'Embedded Xray + sing-box; administrator authorization on connect' },
        upstream: {
          title: 'Upstream Proxy Mode',
          desc: 'TUN & Split Tunnel connected directly to external SOCKS5 client',
        },
        proxy: { title: 'Local Proxy Selected', desc: 'Only explicitly configured apps use the local proxy; no system settings changed' },
        system_proxy: { title: 'System Proxy Selected', desc: 'Desktop-wide proxy for compatible apps' },
        core: { title: 'Core Mode Selected', desc: 'Embedded Xray on local inbound ports only' },
      };
      const info = modeLabels[newMode] || {
        title: 'Mode Changed',
        desc: `Operating mode set to ${newMode.toUpperCase()}`,
      };
      toast.info(info.title, info.desc);

      if (connectedRef.current) {
        const targetId = newMode === 'upstream' ? '' : (activeProfileIdRef.current || selectedProfileIdRef.current || profilesRef.current[0]?.id || '');
        if (newMode !== 'upstream' && !targetId) {
          void enqueueVpnTarget({connected:false, profileId:'', mode:newMode});
          toast.info('Select a Config', 'Choose a config profile for this mode.');
        } else {
          void enqueueVpnTarget({connected:true, profileId:targetId, mode:newMode});
        }
      }
    },
    [refreshData, enqueueVpnTarget]
  );

  const handleSwitchToTun = useCallback(() => {
    handleModeChange('tun');
  }, [handleModeChange]);

  // Windows Auto-Start Toggle
  const handleToggleAutoStart = useCallback(async () => {
    const prev = settingsRef.current;
    const current = prev.autoStart ?? true;
    const nextVal = !current;
    const updatedSettings: Settings = {
      ...prev,
      autoStart: nextVal,
    };
    settingsRef.current = updatedSettings;
    setSettings(updatedSettings);
    try {
      await AppService.SaveSettings(updatedSettings);
      toast.success(
        nextVal ? 'Start on Login Enabled' : 'Start on Login Disabled',
        nextVal
          ? 'The client will now launch automatically on login.'
          : 'Auto-launch on login has been disabled.'
      );
    } catch (err: any) {
      settingsRef.current = prev;
      setSettings(prev);
      toast.error('Failed to change startup setting', err?.message || String(err));
    }
  }, []);

  // Auto-Connect on Launch Toggle
  const handleToggleAutoConnect = useCallback(async () => {
    const prev = settingsRef.current;
    const nextVal = !prev.autoConnect;
    const updatedSettings: Settings = {
      ...prev,
      autoConnect: nextVal,
    };
    settingsRef.current = updatedSettings;
    setSettings(updatedSettings);
    try {
      await AppService.SaveSettings(updatedSettings);
      toast.info(
        nextVal ? 'Auto-Connect Enabled' : 'Auto-Connect Disabled',
        nextVal ? 'Will connect automatically upon app launch.' : 'Will require manual connection.'
      );
    } catch (err: any) {
      settingsRef.current = prev;
      setSettings(prev);
      toast.error('Failed to update auto-connect', err?.message || String(err));
    }
  }, []);

  // Periodic Auto Update Check Toggle & Interval (1..24h)
  const handleToggleAutoCheckUpdates = useCallback(async () => {
    const current = settingsRef.current.autoCheckUpdates ?? true;
    const nextVal = !current;
    const hours = settingsRef.current.autoCheckUpdateHours || 4;
    const ok = await handleUpdateSettings({
      autoCheckUpdates: nextVal,
      autoCheckUpdatesConfigured: true,
    });
    if (ok) {
      toast.info(
        nextVal ? 'Periodic Update Check Enabled' : 'Periodic Update Check Disabled',
        nextVal
          ? `Will check GitHub Releases every ${hours} hour${hours > 1 ? 's' : ''} while running.`
          : 'Background interval checks disabled. Startup alerts & manual updates remain active.'
      );
    }
  }, [handleUpdateSettings]);

  const handleChangeAutoCheckHours = useCallback(
    async (hours: number) => {
      const clamped = Math.min(24, Math.max(1, Math.round(hours)));
      const ok = await handleUpdateSettings({
        autoCheckUpdateHours: clamped,
        autoCheckUpdatesConfigured: true,
      });
      if (ok) {
        toast.info(
          'Update Check Interval Saved',
          `Auto-check scheduled every ${clamped} hour${clamped > 1 ? 's' : ''}.`
        );
      }
    },
    [handleUpdateSettings]
  );

  // DNS Preset Selection
  const handleSelectDnsPreset = useCallback(async (preset: DnsPreset) => {
    setDnsProvider(preset.id);
    if (preset.id !== 'custom') {
      primaryDnsRef.current = preset.primary;
      secondaryDnsRef.current = preset.secondary;
      setPrimaryDns(preset.primary);
      setSecondaryDns(preset.secondary);
      const prev = settingsRef.current;
      const updatedSettings: Settings = {
        ...prev,
        dnsProvider: preset.id,
        primaryDns: preset.primary,
        secondaryDns: preset.secondary,
      };
      settingsRef.current = updatedSettings;
      setSettings(updatedSettings);
      try {
        await AppService.SaveSettings(updatedSettings);
        toast.success(
          'DNS Resolver Updated',
          `Using ${preset.name} (${preset.primary}${preset.secondary ? ' / ' + preset.secondary : ''})`
        );
      } catch (err: any) {
        settingsRef.current = prev;
        setSettings(prev);
        toast.error('Failed to save DNS', err?.message || String(err));
      }
    }
  }, []);

  // Custom DNS Save
  const handleSaveCustomDns = useCallback(async () => {
    const p = primaryDnsRef.current.trim();
    const s = secondaryDnsRef.current.trim();
    if (!p) {
      toast.error('Invalid DNS', 'Primary DNS IP address is required.');
      return;
    }
    const prev = settingsRef.current;
    const updatedSettings: Settings = {
      ...prev,
      dnsProvider: 'custom',
      primaryDns: p,
      secondaryDns: s,
    };
    settingsRef.current = updatedSettings;
    setSettings(updatedSettings);
    setDnsProvider('custom');
    try {
      await AppService.SaveSettings(updatedSettings);
      toast.success('Custom DNS Saved', `Primary: ${p}${s ? ' | Secondary: ' + s : ''}`);
    } catch (err: any) {
      settingsRef.current = prev;
      setSettings(prev);
      toast.error('Failed to save DNS', err?.message || String(err));
    }
  }, []);

  // Split Tunneling & Visual Flow Handlers (single atomic SaveSettings write; stable references for React.memo tabs)
  const applyVisualRouting = useCallback(
    async (
      newSystemGateway: RouteTarget,
      newAppRoutes: Record<string, RouteTarget>,
      appsList: string[]
    ) => {
      const serializedRoutes = JSON.stringify(newAppRoutes);
      systemGatewayRef.current = newSystemGateway;
      appRoutesRef.current = newAppRoutes;
      lastRoutesJsonRef.current = serializedRoutes;
      setSystemGateway(newSystemGateway);
      setAppRoutes(newAppRoutes);
      localStorage.setItem('split_system_gateway', newSystemGateway);
      localStorage.setItem('split_app_routes', serializedRoutes);

      // Explicit per-app targets are authoritative; legacy mode stays in safe all-proxy fallback.
      const backendMode: 'all' | 'whitelist' | 'blacklist' = 'all';
      const backendApps: string[] = [];

      const updatedSettings: Settings = {
        ...settingsRef.current,
        splitTunnelMode: backendMode,
        splitTunnelApps: appsList,
        splitDriverApps: backendApps,
        splitSystemGateway: newSystemGateway,
        splitAppRoutes: serializedRoutes,
      };
      settingsRef.current = updatedSettings;
      setSettings(updatedSettings);

      try {
        await AppService.SaveSettings(updatedSettings);
        if (connectedRef.current) toast.info('Routes saved', 'Reconnect to apply these routes.');
      } catch (err: any) {
        toast.error('Failed to save routes', err?.message || String(err));
        await refreshData();
      }
    },
    [refreshData]
  );

  const handleSelectExe = useCallback(async () => {
    try {
      const selected = await AppService.SelectAppExecutable();
      if (!selected) return;
      const currentApps = settingsRef.current.splitTunnelApps || [];
      const baseName = selected.split(/[\\/]/).pop() || selected;
      const alreadyExists = currentApps.some(
        (a) =>
          a.toLowerCase() === selected.toLowerCase() ||
          a.toLowerCase() === baseName.toLowerCase()
      );
      if (alreadyExists) return;
      const updatedApps = [...currentApps, selected];
      const sysGw = systemGatewayRef.current;
      const defaultRoute: RouteTarget = defaultAppRoute(sysGw, runningProxies);
      const updatedRoutes = { ...appRoutesRef.current, [selected]: defaultRoute };
      await applyVisualRouting(sysGw, updatedRoutes, updatedApps);
    } catch (err: any) {
      console.error('File Selection Error', err);
    }
  }, [applyVisualRouting, runningProxies]);

  const handleOpenRunningApps = useCallback(async () => {
    setShowRunningAppsModal(true);
    setRunningAppsLoading(true);
    setAppSearchQuery('');
    try {
      const apps = await AppService.GetRunningApps();
      setRunningApps(apps || []);
    } catch (err: any) {
      console.error('Running Apps Error', err);
    } finally {
      setRunningAppsLoading(false);
    }
  }, []);

  const handleAddRunningApp = useCallback(
    async (app: { name: string; path: string }) => {
      try {
        const currentApps = settingsRef.current.splitTunnelApps || [];
        const baseName = app.name;
        const alreadyExists = currentApps.some(
          (a) =>
            a.toLowerCase() === app.path.toLowerCase() ||
            a.toLowerCase() === baseName.toLowerCase()
        );
        if (alreadyExists) return;
        const updatedApps = [...currentApps, app.path];
        const sysGw = systemGatewayRef.current;
        const defaultRoute: RouteTarget = defaultAppRoute(sysGw, runningProxies);
        const updatedRoutes = { ...appRoutesRef.current, [app.path]: defaultRoute };
        await applyVisualRouting(sysGw, updatedRoutes, updatedApps);
      } catch (err: any) {
        console.error('Failed to add running app', err);
      }
    },
    [applyVisualRouting, runningProxies]
  );

  const handleAddPreset = useCallback(
    async (preset: { name: string; exe: string }) => {
      try {
        const currentApps = settingsRef.current.splitTunnelApps || [];
        const already = currentApps.some(
          (a) =>
            a.toLowerCase().includes(preset.exe.toLowerCase()) ||
            a.toLowerCase().includes(preset.name.toLowerCase())
        );
        if (already) return;

        let targetPath = preset.exe;
        try {
          const running = await AppService.GetRunningApps();
          const match = running?.find(
            (r) =>
              r.name.toLowerCase() === preset.exe.toLowerCase() ||
              r.name.toLowerCase().includes(preset.name.toLowerCase())
          );
          if (match && match.path) {
            targetPath = match.path;
          }
        } catch (_) {}

        const updatedApps = [...currentApps, targetPath];
        const sysGw = systemGatewayRef.current;
        const defaultRoute: RouteTarget = defaultAppRoute(sysGw, runningProxies);
        const updatedRoutes = { ...appRoutesRef.current, [targetPath]: defaultRoute };
        await applyVisualRouting(sysGw, updatedRoutes, updatedApps);
      } catch (err: any) {
        console.error('Failed to add preset', err);
      }
    },
    [applyVisualRouting, runningProxies]
  );

  const handleClearAllApps = useCallback(async () => {
    const currentApps = settingsRef.current.splitTunnelApps || [];
    if (currentApps.length === 0) return;
    const ok = await confirmDialog.ask({
      title: 'Clear Application Rules',
      message: `Are you sure you want to remove all ${currentApps.length} configured application rules?`,
      confirmText: 'Clear All',
      cancelText: 'Cancel',
      isDestructive: true,
      icon: 'trash',
    });
    if (ok) {
      await applyVisualRouting(systemGatewayRef.current, {}, []);
    }
  }, [applyVisualRouting]);

  const filteredRunningApps = useMemo(() => {
    if (!appSearchQuery.trim()) return runningApps;
    const q = appSearchQuery.toLowerCase();
    return runningApps.filter(
      (app) => app.name.toLowerCase().includes(q) || app.path.toLowerCase().includes(q)
    );
  }, [runningApps, appSearchQuery]);

  const refreshRunningProxies = useCallback(async () => {
    try {
      const list = await AppService.GetRunningProxies();
      setRunningProxies((list || []) as RunningProxyInfo[]);
    } catch (err) {
      console.error('Failed to refresh proxy sessions:', err);
    }
  }, []);

  useEffect(() => {
    if (selectedTab !== 'proxies' && selectedTab !== 'split') return;
    let active = true;
    const refresh = async () => {
      try {
        const list = await AppService.GetRunningProxies();
        if (active) setRunningProxies((list || []) as RunningProxyInfo[]);
      } catch (_) {}
    };
    void refresh();
    const timer = window.setInterval(refresh, 2000);
    return () => { active = false; window.clearInterval(timer); };
  }, [selectedTab]);

  const handleStartProxy = useCallback(async (profileId: string) => {
    setProxyBusyId(profileId);
    try {
      const proxy = await AppService.StartProfileProxy(profileId);
      toast.success('Proxy started', 'SOCKS5 127.0.0.1:' + proxy.socksPort + ' · HTTP 127.0.0.1:' + proxy.httpPort);
      await refreshRunningProxies();
      if (connectedRef.current && modeRef.current === 'tun') {
        toast.info('Reconnect TUN to apply routes', 'The new proxy is running independently and will appear in Split Tunnel after reconnecting.');
      }
    } catch (err: any) {
      toast.error('Could not start proxy', err?.message || String(err));
    } finally {
      setProxyBusyId(null);
    }
  }, [refreshRunningProxies]);

  const handleStopProxy = useCallback(async (profileId: string) => {
    setProxyBusyId(profileId);
    try {
      await AppService.StopProfileProxy(profileId);
      toast.success('Proxy stopped', 'Only this proxy session was stopped.');
      await refreshRunningProxies();
    } catch (err: any) {
      toast.error('Could not stop proxy', err?.message || String(err));
    } finally {
      setProxyBusyId(null);
    }
  }, [refreshRunningProxies]);

  // Emergency Reset Network
  const handleResetNetwork = useCallback(async () => {
    const ok = await confirmDialog.ask({
      title: 'Reset Network',
      message:
        'This will disconnect Splitix and release its own network resources. Continue?',
      confirmText: 'Reset Network',
      cancelText: 'Cancel',
      isDestructive: true,
      icon: 'warning',
    });
    if (!ok) return;

    try {
      desiredVpnTargetRef.current = null;
      connectedRef.current = false;
      activeProfileIdRef.current = '';
      setConnected(false);
      setActiveProfileId('');
      await AppService.ResetNetwork();
      await refreshData();
    } catch (err: any) {
      console.error('Reset Failed', err);
    }
  }, [refreshData]);

  // Import from clipboard or manual
  const handleImportClipboardDirect = useCallback(async () => {
    try {
      let text = '';
      try {
        text = await Clipboard.Text();
      } catch (e) {
        text = await navigator.clipboard.readText();
      }

      const isProxyLink =
        /hy2:\/\/|vless:\/\/|vmess:\/\/|trojan:\/\/|ss:\/\/|hysteria2?:\/\/|tuic:\/\//i.test(text || '');

      if (!text || text.trim() === '' || !isProxyLink) {
        setImportText(text ? text.trim() : '');
        setShowImportModal(true);
        return;
      }

      const lines = text.trim().split('\n').filter((l) => l.trim().length > 0);
      const firstLine = lines[0].trim();
      let previewTag = '';
      try {
        const hashIdx = firstLine.indexOf('#');
        if (hashIdx !== -1) {
          previewTag = decodeURIComponent(firstLine.slice(hashIdx + 1));
        }
      } catch (_) {}

      const nodeSummary = previewTag
        ? `"${previewTag}" ${lines.length > 1 ? `(+${lines.length - 1} more)` : ''}`
        : `${lines.length} configuration(s)`;

      const shouldImport = await confirmDialog.ask({
        title: 'Import from Clipboard',
        message: `Found ${nodeSummary} in your clipboard. Do you want to import this configuration now?`,
        confirmText: 'Import',
        cancelText: 'Edit / Manual',
        isDestructive: false,
        icon: 'question',
      });

      if (!shouldImport) {
        setImportText(text.trim());
        setShowImportModal(true);
        return;
      }

      const startTime = Date.now();
      loading.show({
        title: 'Importing Configurations',
        message: 'Parsing protocols and building proxy nodes...',
        variant: 'terminal',
        timeout: 6500,
      });

      await AppService.ImportFromClipboard(text.trim());
      await refreshData();
      const elapsed = Date.now() - startTime;
      const remaining = Math.max(0, 5000 - elapsed);
      if (remaining > 0) {
        await new Promise((r) => setTimeout(r, remaining));
      }
      loading.hide();
    } catch (err: any) {
      loading.hide();
      setImportText('');
      setShowImportModal(true);
      toast.error('Import Failed', err?.message || 'Failed to parse configurations');
    }
  }, [refreshData]);

  const handleImportManual = async (override?: string) => {
    const content = override ?? importText;
    if (!content.trim()) return;
    setImportLoading(true);
    setImportError('');

    const startTime = Date.now();
    loading.show({
      title: 'Importing Configurations',
      message: 'Parsing and validating nodes...',
      variant: 'terminal',
      timeout: 6500,
    });
    try {
      await AppService.ImportFromClipboard(content.trim());
      await refreshData();
      setImportText('');
      setShowImportModal(false);
      const elapsed = Date.now() - startTime;
      const remaining = Math.max(0, 5000 - elapsed);
      if (remaining > 0) {
        await new Promise((r) => setTimeout(r, remaining));
      }
      loading.hide();
    } catch (err: any) {
      loading.hide();
      const msg = err?.message || 'Failed to parse configurations';
      setImportError(msg);
      setShowImportModal(true);
    } finally {
      setImportLoading(false);
    }
  };

  const handleAddSubscription = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subUrl.trim()) return;
    setSubLoading(true);
    setSubError('');
    loading.show({
      title: 'Syncing Subscription',
      message: 'Fetching and decrypting remote nodes...',
      successTitle: 'Subscription Sync',
      successHighlight: 'Successful',
      successMessage: 'All subscription nodes updated and ready.',
      variant: 'sync',
    });
    try {
      await AppService.AddSubscription(subName.trim() || 'Subscription', subUrl.trim());
      await refreshData();
      await new Promise((r) => setTimeout(r, 600));
      loading.hide();
      setShowSubModal(false);
      setSubName('');
      setSubUrl('');
    } catch (err: any) {
      loading.hide();
      const msg = err?.message || 'Failed to update subscription';
      setSubError(msg);
    } finally {
      setSubLoading(false);
    }
  };

  const handleCloseUpdateModal = (dontAskAgain: boolean) => {
    if (dontAskAgain && availableUpdate) {
      localStorage.setItem('splitix_skip_update_version', availableUpdate.version);
      toast.info('Notification Suppressed', `Skipping update prompts for ${availableUpdate.version}`);
    }
    setShowUpdateModal(false);
  };

  const handleUpdateNow = () => {
    setShowUpdateModal(false);
    handleSelectTab('app_settings');
  };

  const handleUpdateAllSubscriptions = useCallback(async () => {
    const subs = subscriptionsRef.current;
    if (updatingSubsRef.current || subs.length === 0) return;
    updatingSubsRef.current = true;
    setUpdatingSubs(true);
    toast.info('Updating Subscriptions', `Syncing ${subs.length} subscription(s)...`);
    try {
      const count = await AppService.UpdateAllSubscriptions();
      await refreshData();
      toast.success('Subscriptions Updated', `Successfully updated ${count} subscription(s).`);
    } catch (err: any) {
      toast.error('Subscription Update Failed', err?.message || 'Could not update subscriptions');
    } finally {
      updatingSubsRef.current = false;
      setUpdatingSubs(false);
    }
  }, [refreshData]);

  const handleUpdateSingleSubscription = useCallback(
    async (sub: Subscription, e?: React.MouseEvent) => {
      if (e) e.stopPropagation();
      if (updatingSubIdRef.current) return;
      updatingSubIdRef.current = sub.id;
      setUpdatingSubId(sub.id);
      toast.info('Updating Subscription', `Syncing "${sub.name}"...`);
      try {
        await AppService.UpdateSubscription(sub.id);
        await refreshData();
        toast.success('Subscription Updated', `"${sub.name}" updated successfully.`);
      } catch (err: any) {
        toast.error('Update Failed', err?.message || 'Failed to update subscription');
      } finally {
        updatingSubIdRef.current = null;
        setUpdatingSubId(null);
      }
    },
    [refreshData]
  );

  const handleDeleteSubscriptionWithConfirm = useCallback(
    async (sub: Subscription, e?: React.MouseEvent) => {
      if (e) e.stopPropagation();
      const ok = await confirmDialog.ask({
        title: 'Delete Subscription',
        message: `Are you sure you want to delete "${sub.name}" and all of its ${sub.profileCount || 0} nodes?`,
        confirmText: 'Delete',
        cancelText: 'Cancel',
        isDestructive: true,
        icon: 'trash',
      });
      if (ok) {
        try {
          await AppService.DeleteSubscription(sub.id);
          await refreshData();
          toast.success('Subscription Deleted', `Removed "${sub.name}".`);
        } catch (err: any) {
          toast.error('Delete Failed', err?.message || 'Failed to delete subscription');
        }
      }
    },
    [refreshData]
  );

  const handlePing = useCallback(async (id: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setPingingMap((prev) => ({ ...prev, [id]: true }));
    try {
      const ping = await AppService.PingProfile(id);
      if (typeof ping === 'number') {
        setProfiles((prev) => prev.map((p) => (p.id === id ? { ...p, ping } : p)));
      }
    } catch (err) {
      console.error('PingProfile error:', err);
    } finally {
      setPingingMap((prev) => ({ ...prev, [id]: false }));
    }
  }, []);

  const handlePingAll = useCallback(async () => {
    if (profilesRef.current.length === 0) return;
    setPingingAll(true);
    try {
      const results = await AppService.PingAllProfiles();
      if (results) {
        setProfiles((prev) =>
          prev.map((p) => {
            const pingVal = results[p.id];
            return typeof pingVal === 'number' ? { ...p, ping: pingVal } : p;
          })
        );
      }
    } catch (err) {
      console.error(err);
    } finally {
      setPingingAll(false);
    }
  }, []);

  const handleOpenEditModal = useCallback((p: Profile, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const parsed = parseProfileToForm(p);
    setEditForm(parsed);
    setIsNewConfig(false);
    setEditTab(isNativeProfileJSON(p.outboundJson) ? 'json' : 'form');
    setEditError('');
    setShowEditModal(true);
  }, []);

  useEffect(() => {
    const onLoginRetry = (event: Event) => {
      const id = (event as CustomEvent<{ profileId: string }>).detail?.profileId;
      const profile = profiles.find(p => p.id === id);
      if (!profile) return;
      try {
        const native = JSON.parse(profile.outboundJson);
        if (native?.type !== 'openvpn-client' || native?.auth_retry !== 'interact') return;
      } catch (_) { return; }
      handleOpenEditModal(profile);
      setEditError('Connection failed. Check server reachability and login details. If needed, correct the credentials, save, and connect again.');
    };
    window.addEventListener('splitix:openvpn-login-retry', onLoginRetry);
    return () => window.removeEventListener('splitix:openvpn-login-retry', onLoginRetry);
  }, [profiles, handleOpenEditModal]);

  const handleOpenCreateCustom = useCallback(() => {
    let randomUuid = 'b831381d-6324-4d53-ad4f-8cda48b30811';
    try {
      if (typeof crypto !== 'undefined' && crypto.randomUUID) {
        randomUuid = crypto.randomUUID();
      }
    } catch (_) {}

    const initial: ConfigFormState = {
      id: `prof-${Date.now()}`,
      name: 'Custom Node',
      protocol: 'vless',
      server: '',
      port: 443,
      uuid: randomUuid,
      password: '',
      method: 'aes-256-gcm',
      flow: 'none',
      network: 'tcp',
      security: 'reality',
      serverName: '',
      path: '',
      hostHeader: '',
      fingerprint: 'chrome',
      publicKey: '',
      shortId: '',
      spiderX: '',
      rawJson: '',
    };
    initial.rawJson = JSON.stringify(buildOutboundFromForm(initial), null, 2);
    setEditForm(initial);
    setIsNewConfig(true);
    setEditTab('form');
    setEditError('');
    setShowEditModal(true);
  }, []);

  const updateEditField = (field: keyof ConfigFormState, value: any) => {
    setEditForm((prev) => {
      const updated = { ...prev, [field]: value };
      if (editTab === 'form') {
        try {
          const ob = buildOutboundFromForm(updated);
          updated.rawJson = JSON.stringify(ob, null, 2);
        } catch (_) {}
      }
      return updated;
    });
  };

  const formatEditJson = () => {
    try {
      const parsed = JSON.parse(editForm.rawJson);
      setEditForm((prev) => ({
        ...prev,
        rawJson: JSON.stringify(parsed, null, 2),
      }));
      setEditError('');
    } catch (err: any) {
      setEditError(`Invalid JSON: ${err?.message || 'Syntax error'}`);
    }
  };

  const handleSaveProfile = async () => {
    setEditError('');
    let outboundObj: any = null;

    if (editTab === 'json') {
      try {
        outboundObj = JSON.parse(editForm.rawJson);
      } catch (err: any) {
        setEditError(`Invalid JSON: ${err?.message || 'Syntax error'}`);
        return;
      }
    } else {
      if (!editForm.server.trim()) {
        setEditError('Server address is required');
        return;
      }
      if (!editForm.port || editForm.port < 1 || editForm.port > 65535) {
        setEditError('Please enter a valid port between 1 and 65535');
        return;
      }
      if (editForm.protocol === 'vless' && !editForm.uuid.trim()) {
        setEditError('User UUID is required for VLESS');
        return;
      }
      if (editForm.protocol === 'vmess' && !editForm.uuid.trim()) {
        setEditError('User UUID is required for VMess');
        return;
      }
      if (editForm.protocol === 'trojan' && !editForm.password.trim() && !editForm.uuid.trim()) {
        setEditError('Password or UUID is required for Trojan');
        return;
      }
      if (editForm.protocol === 'shadowsocks' && !editForm.password.trim()) {
        setEditError('Password is required for Shadowsocks');
        return;
      }

      outboundObj = buildOutboundFromForm(editForm);
    }

    setEditSaving(true);
    try {
      const protocol = (outboundObj.type === 'openvpn-client' ? 'openvpn' : outboundObj.type || outboundObj.protocol || editForm.protocol || 'vless').toLowerCase();
      let server = editForm.server;
      let port = Number(editForm.port);
      const tag = (outboundObj.type && outboundObj.tag) || (editForm.name && editForm.name.trim()) || outboundObj.tag || `${protocol}-node`;
      outboundObj.tag = tag;

      if (outboundObj.settings?.vnext?.[0]) {
        server = outboundObj.settings.vnext[0].address || server;
        port = outboundObj.settings.vnext[0].port || port;
      } else if (outboundObj.settings?.servers?.[0]) {
        server = outboundObj.settings.servers[0].address || server;
        port = outboundObj.settings.servers[0].port || port;
      }

      const existing = profiles.find((p) => p.id === editForm.id);
      const updatedProfile: Profile = {
        id: editForm.id || `prof-${Date.now()}`,
        name: tag,
        protocol: protocol,
        server: server,
        port: port,
        rawLink: existing?.rawLink || '',
        outboundJson: JSON.stringify(outboundObj),
        ping: existing?.ping ?? -1,
        subscriptionId: existing?.subscriptionId,
        createdAt: existing?.createdAt || new Date().toISOString(),
      };

      await AppService.UpdateProfile(updatedProfile);
      await refreshData();
      setShowEditModal(false);
      toast.success(
        isNewConfig ? 'Configuration Created' : 'Configuration Updated',
        `"${updatedProfile.name}" (${updatedProfile.protocol.toUpperCase()}) saved successfully.`
      );
    } catch (err: any) {
      setEditError(err?.message || 'Failed to save configuration');
    } finally {
      setEditSaving(false);
    }
  };

  const handleDeleteProfile = useCallback(async (id: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    const target = profilesRef.current.find((p) => p.id === id);
    const ok = await confirmDialog.ask({
      title: 'Delete Configuration',
      message: `Are you sure you want to delete "${target?.name || 'this configuration'}"? This action cannot be undone.`,
      confirmText: 'Delete',
      cancelText: 'Cancel',
      isDestructive: true,
      icon: 'trash',
    });
    if (ok) {
      await AppService.DeleteProfile(id);
      if (selectedProfileIdRef.current === id) {
        setSelectedProfileId('');
      }
      refreshData();
    }
  }, []);

  const handleClearAllProfiles = useCallback(async () => {
    const currentProfiles = profilesRef.current;
    if (currentProfiles.length === 0) return;
    const ok = await confirmDialog.ask({
      title: 'Delete All Configs',
      message: `Are you sure you want to remove all ${currentProfiles.length} configurations? This action cannot be undone.`,
      confirmText: 'Delete All',
      cancelText: 'Cancel',
      isDestructive: true,
      icon: 'trash',
    });
    if (ok) {
      for (const p of currentProfiles) {
        try {
          await AppService.DeleteProfile(p.id);
        } catch (_) {}
      }
      selectedProfileIdRef.current = '';
      setSelectedProfileId('');
      await refreshData();
    }
  }, [refreshData]);

  const handleDeleteSubscription = async (sub: Subscription) => {
    const ok = await confirmDialog.ask({
      title: 'Delete Subscription',
      message: `Delete subscription "${sub.name}" and remove all related proxy nodes?`,
      confirmText: 'Delete',
      cancelText: 'Cancel',
      isDestructive: true,
      icon: 'trash',
    });
    if (ok) {
      await AppService.DeleteSubscription(sub.id);
      await refreshData();
    }
  };

  const filteredProfiles = useMemo(() => {
    return profiles.filter((p) => {
      return (
        p.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        p.server.toLowerCase().includes(searchQuery.toLowerCase()) ||
        p.protocol.toLowerCase().includes(searchQuery.toLowerCase())
      );
    });
  }, [profiles, searchQuery]);

  const manualProfiles = useMemo(() => {
    return filteredProfiles.filter((p) => !p.subscriptionId);
  }, [filteredProfiles]);

  const activeProfile = useMemo(() => {
    const targetId = connected ? activeProfileId : selectedProfileId;
    return profiles.find((p) => p.id === targetId) || profiles[0];
  }, [connected, activeProfileId, selectedProfileId, profiles]);

  return (
    <div className="flex h-screen w-screen bg-[#111216] text-white overflow-hidden font-sans select-none antialiased">
      {/* Sidebar Dock Rail */}
      <Sidebar
        selectedTab={selectedTab}
        setSelectedTab={handleSelectTab}
        connected={connected}
        mode={mode}
        onResetNetwork={handleResetNetwork}
        onModeChange={handleModeChange}
      />

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col h-full min-w-0 overflow-hidden bg-[#111216] relative">
        <TitleBar />

        <main className="flex-1 flex flex-col bg-[#111216] overflow-hidden min-w-0 relative">
          {visitedTabs.connect && (
            <KeepAlivePane isActive={selectedTab === 'connect'}>
              <ConnectTab
                connected={connected}
                connecting={connecting}
                connectedAt={connectedAt}
                isActive={selectedTab === 'connect'}
                mode={mode}
                activeProfile={activeProfile}
                profiles={profiles}
                selectedProfileId={selectedProfileId}
                upstreamHost={settings.upstreamHost}
                upstreamPort={settings.upstreamPort}
                showQuickPicker={showQuickPicker}
                setShowQuickPicker={setShowQuickPicker}
                onToggleConnect={handleToggleConnect}
                onModeChange={handleModeChange}
                onSelectTab={handleSelectTab}
                onPing={handlePing}
                pingingMap={pingingMap}
                onSelectProfile={handleSelectQuickProfile}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.configs && (
            <KeepAlivePane isActive={selectedTab === 'configs'}>
              <ConfigsTab
                configViewMode={configViewMode}
                setConfigViewMode={setConfigViewMode}
                profiles={profiles}
                subscriptions={subscriptions}
                manualProfiles={manualProfiles}
                filteredProfiles={filteredProfiles}
                searchQuery={searchQuery}
                setSearchQuery={setSearchQuery}
                updatingSubs={updatingSubs}
                updatingSubId={updatingSubId}
                pingingMap={pingingMap}
                pingingAll={pingingAll}
                connected={connected}
                activeProfileId={activeProfileId}
                selectedProfileId={selectedProfileId}
                setSelectedProfileId={handleSelectConfigProfile}
                onPing={handlePing}
                onPingAll={handlePingAll}
                onDeleteProfile={handleDeleteProfile}
                onClearAllProfiles={handleClearAllProfiles}
                onOpenEditModal={handleOpenEditModal}
                onImportClipboardDirect={handleImportClipboardDirect}
                onOpenCreateCustom={handleOpenCreateCustom}
                onOpenSubModal={handleOpenSubModal}
                onUpdateSingleSubscription={handleUpdateSingleSubscription}
                onDeleteSubscriptionWithConfirm={handleDeleteSubscriptionWithConfirm}
                onUpdateAllSubscriptions={handleUpdateAllSubscriptions}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.proxies && (
            <KeepAlivePane isActive={selectedTab === 'proxies'}>
              <ProxiesTab
                profiles={profiles}
                runningProxies={runningProxies}
                loadingProfileId={proxyBusyId}
                connected={connected}
                mode={mode}
                onStart={handleStartProxy}
                onStop={handleStopProxy}
                onRefresh={refreshRunningProxies}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.split && (
            <KeepAlivePane isActive={selectedTab === 'split'}>
              <SplitTab
                settings={settings}
                connected={connected}
                systemGateway={systemGateway}
                appRoutes={appRoutes}
                runningProxies={runningProxies}
                mode={mode}
                isActive={selectedTab === 'split'}
                onSwitchToTun={handleSwitchToTun}
                applyVisualRouting={applyVisualRouting}
                onSelectExe={handleSelectExe}
                onOpenRunningApps={handleOpenRunningApps}
                onAddPreset={handleAddPreset}
                onClearAllApps={handleClearAllApps}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.tun_settings && (
            <KeepAlivePane isActive={selectedTab === 'tun_settings'}>
              <TunSettingsTab
                settings={settings}
                connected={connected}
                mode={mode}
                isActive={selectedTab === 'tun_settings'}
                onSwitchToTun={handleSwitchToTun}
                onUpdateSettings={handleUpdateSettings}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.socks && (
            <KeepAlivePane isActive={selectedTab === 'socks'}>
              <SocksTab
                mode={mode}
                connected={connected}
                settings={settings}
                onUpdateSettings={handleUpdateSettings}
                onModeChange={handleModeChange}
                onResetNetwork={handleResetNetwork}
              />
            </KeepAlivePane>
          )}

          {visitedTabs.app_settings && (
            <KeepAlivePane isActive={selectedTab === 'app_settings'}>
              <SettingsTab
                settings={settings}
                coreVersion={coreVersion}
                dnsProvider={dnsProvider}
                primaryDns={primaryDns}
                secondaryDns={secondaryDns}
                setDnsProvider={setDnsProvider}
                setPrimaryDns={setPrimaryDns}
                setSecondaryDns={setSecondaryDns}
                onToggleAutoStart={handleToggleAutoStart}
                onToggleAutoConnect={handleToggleAutoConnect}
                onToggleAutoCheckUpdates={handleToggleAutoCheckUpdates}
                onChangeAutoCheckHours={handleChangeAutoCheckHours}
                availableUpdate={availableUpdate}
                onSelectDnsPreset={handleSelectDnsPreset}
                onSaveCustomDns={handleSaveCustomDns}
              />
            </KeepAlivePane>
          )}
        </main>
      </div>

      {/* Dialogs and Overlays */}
      {showSubModal && (
        <SubscriptionModal
          show={showSubModal}
          onClose={() => setShowSubModal(false)}
          subscriptions={subscriptions}
          subName={subName}
          setSubName={setSubName}
          subUrl={subUrl}
          setSubUrl={setSubUrl}
          subLoading={subLoading}
          subError={subError}
          onAddSubscription={handleAddSubscription}
          onDeleteSubscription={handleDeleteSubscription}
        />
      )}

      {showImportModal && (
        <ImportModal
          show={showImportModal}
          onClose={() => setShowImportModal(false)}
          importText={importText}
          setImportText={setImportText}
          importError={importError}
          importLoading={importLoading}
          onImportManual={handleImportManual}
          onOpenCreateCustom={handleOpenCreateCustom}
        />
      )}

      {showEditModal && (
        <ConfigEditModal
          show={showEditModal}
          onClose={() => setShowEditModal(false)}
          isNewConfig={isNewConfig}
          editTab={editTab}
          setEditTab={setEditTab}
          editForm={editForm}
          setEditForm={setEditForm}
          updateEditField={updateEditField}
          editSaving={editSaving}
          editError={editError}
          formatEditJson={formatEditJson}
          onSaveProfile={handleSaveProfile}
        />
      )}

      {showRunningAppsModal && (
        <RunningAppsModal
          show={showRunningAppsModal}
          onClose={() => setShowRunningAppsModal(false)}
          runningApps={runningApps}
          runningAppsLoading={runningAppsLoading}
          filteredRunningApps={filteredRunningApps}
          appSearchQuery={appSearchQuery}
          setAppSearchQuery={setAppSearchQuery}
          settings={settings}
          onAddRunningApp={handleAddRunningApp}
        />
      )}

      {showUpdateModal && availableUpdate && (
        <UpdatePromptModal
          show={showUpdateModal}
          updateInfo={availableUpdate}
          onClose={handleCloseUpdateModal}
          onUpdateNow={handleUpdateNow}
        />
      )}

      <Toaster />
      <LoadingOverlay />
      <ConfirmModal />
    </div>
  );
}
