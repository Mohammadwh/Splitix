import React from 'react';
import { Check, Network, Play, RefreshCw, Server, Shield, Stop, Wifi } from '../../icons';
import type { Profile } from '../../../bindings/changeme/internal/storage/models';
import type { RunningProxyInfo } from '../../types';

interface ProxiesTabProps {
  profiles: Profile[];
  runningProxies: RunningProxyInfo[];
  loadingProfileId: string | null;
  connected: boolean;
  mode: string;
  onStart: (profileId: string) => void;
  onStop: (profileId: string) => void;
  onRefresh: () => void;
}

export const ProxiesTab: React.FC<ProxiesTabProps> = React.memo(({
  profiles, runningProxies, loadingProfileId, connected, mode, onStart, onStop, onRefresh,
}) => {
  const runningFor = (profileId: string) => runningProxies.find((p) => p.profileId === profileId);
  const extraRunning = runningProxies.filter((p) => !p.isDefault);
  const primary = runningProxies.find((p) => p.isDefault);

  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-4 md:p-5 space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-9 h-9 rounded-xl bg-white/[0.07] border border-white/10 flex items-center justify-center">
            <Network className="w-4 h-4 text-zinc-200" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-white">Multi-Proxy Manager</h2>
            <p className="text-[10px] text-zinc-500">Run multiple profiles on independent local ports.</p>
          </div>
        </div>
        <button type="button" onClick={onRefresh} className="p-2 rounded-lg border border-white/10 text-zinc-400 hover:text-white hover:bg-white/[0.06]" title="Refresh proxy status">
          <RefreshCw className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="grid grid-cols-3 gap-2">
        <div className="modern-surface rounded-xl p-3 border border-white/10">
          <div className="text-[9px] text-zinc-500 uppercase tracking-wider">Running</div>
          <div className="text-xl font-semibold text-white mt-1">{runningProxies.length}</div>
        </div>
        <div className="modern-surface rounded-xl p-3 border border-white/10">
          <div className="text-[9px] text-zinc-500 uppercase tracking-wider">Additional</div>
          <div className="text-xl font-semibold text-white mt-1">{extraRunning.length}</div>
        </div>
        <div className="modern-surface rounded-xl p-3 border border-white/10">
          <div className="text-[9px] text-zinc-500 uppercase tracking-wider">Saved</div>
          <div className="text-xl font-semibold text-white mt-1">{profiles.length}</div>
        </div>
      </div>

      {primary && (
        <section className="space-y-2">
          <div className="text-[10px] font-semibold text-zinc-400 uppercase tracking-wider">Primary connection</div>
          <div className="modern-surface rounded-2xl border border-white/15 p-3 flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-white/[0.08] border border-white/10 flex items-center justify-center">
              <Shield className="w-4 h-4 text-zinc-200" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-xs font-semibold text-white truncate">{primary.name}</div>
              <div className="text-[10px] text-zinc-500 font-mono truncate">{primary.protocol} · SOCKS5 :{primary.socksPort} · HTTP :{primary.httpPort}</div>
            </div>
            <span className="text-[9px] font-semibold text-emerald-300 bg-emerald-400/10 border border-emerald-400/20 rounded-lg px-2 py-1">PRIMARY</span>
          </div>
        </section>
      )}

      <section className="space-y-2">
        <div className="flex items-center justify-between">
          <div className="text-[10px] font-semibold text-zinc-400 uppercase tracking-wider">Additional running proxies</div>
          <span className="text-[9px] text-zinc-500 font-mono">{extraRunning.length} active</span>
        </div>
        {extraRunning.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-white/10 bg-white/[0.02] p-5 text-center">
            <Wifi className="w-5 h-5 text-zinc-600 mx-auto mb-2" />
            <div className="text-xs text-zinc-400">No additional proxies running</div>
            <div className="text-[10px] text-zinc-600 mt-1">Press Play beside a saved profile to start an independent local proxy.</div>
          </div>
        ) : (
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-2">
            {extraRunning.map((proxy) => (
              <div key={proxy.id} className="modern-surface rounded-2xl border border-emerald-400/20 p-3 flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-emerald-400/10 border border-emerald-400/20 flex items-center justify-center">
                  <Server className="w-4 h-4 text-emerald-300" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold text-white truncate">{proxy.name}</div>
                  <div className="text-[10px] text-zinc-500 font-mono truncate">{proxy.protocol} · {proxy.server}</div>
                  <div className="text-[9px] text-emerald-300/80 font-mono mt-1">SOCKS5 :{proxy.socksPort} · HTTP :{proxy.httpPort}</div>
                </div>
                <button type="button" disabled={loadingProfileId === proxy.profileId} onClick={() => onStop(proxy.profileId)} className="w-9 h-9 rounded-xl border border-rose-400/20 bg-rose-400/10 text-rose-300 hover:bg-rose-400/20 disabled:opacity-40 flex items-center justify-center" title="Stop this proxy">
                  {loadingProfileId === proxy.profileId ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Stop className="w-3 h-3" />}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="space-y-2">
        <div className="flex items-center justify-between">
          <div className="text-[10px] font-semibold text-zinc-400 uppercase tracking-wider">Saved profiles</div>
          <span className="text-[9px] text-zinc-500">Ports are allocated automatically</span>
        </div>
        {profiles.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-white/10 p-6 text-center text-xs text-zinc-500">Import a profile first in Configs & Nodes.</div>
        ) : (
          <div className="space-y-1.5">
            {profiles.map((profile) => {
              const running = runningFor(profile.id);
              const busy = loadingProfileId === profile.id;
              const isPrimary = !!running?.isDefault;
              const isExtra = !!running && !running.isDefault;
              return (
                <div key={profile.id} className="rounded-xl bg-white/[0.025] hover:bg-white/[0.045] border border-white/[0.07] px-3 py-2.5 flex items-center gap-3">
                  <div className={"w-2 h-2 rounded-full shrink-0 " + (running ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.5)]' : 'bg-zinc-700')} />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-white truncate">{profile.name}</div>
                    <div className="text-[9px] text-zinc-500 font-mono truncate">{profile.protocol} · {profile.server}:{profile.port}</div>
                    {running && <div className="text-[9px] text-emerald-300/80 font-mono mt-0.5">SOCKS5 :{running.socksPort} · HTTP :{running.httpPort}</div>}
                  </div>
                  {isPrimary ? (
                    <span className="text-[9px] px-2 py-1 rounded-lg bg-white/[0.07] border border-white/10 text-zinc-300">Primary</span>
                  ) : isExtra ? (
                    <button type="button" disabled={busy} onClick={() => onStop(profile.id)} className="px-3 py-2 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-400/20 text-rose-300 text-[10px] font-semibold flex items-center gap-1.5 disabled:opacity-40">
                      {busy ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Stop className="w-2.5 h-2.5" />}
                      Stop
                    </button>
                  ) : (
                    <button type="button" disabled={busy} onClick={() => onStart(profile.id)} className="px-3 py-2 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] border border-white/15 text-white text-[10px] font-semibold flex items-center gap-1.5 disabled:opacity-40">
                      {busy ? <RefreshCw className="w-3 h-3 animate-spin" /> : <Play className="w-2.5 h-2.5" />}
                      Start
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {connected && mode === 'tun' && (
        <div className="rounded-xl border border-amber-400/20 bg-amber-400/[0.05] p-3 text-[10px] text-amber-200/80">
          A newly started proxy becomes available in Split Tunnel after reconnecting TUN. Existing routes are not interrupted.
        </div>
      )}
      <div className="text-[9px] text-zinc-600 flex items-center gap-1.5 pb-2">
        <Check className="w-3 h-3" />
        The primary profile keeps its existing ports. Additional proxies use independent SOCKS5 and HTTP listeners.
      </div>
    </div>
  );
});
ProxiesTab.displayName = 'ProxiesTab';
