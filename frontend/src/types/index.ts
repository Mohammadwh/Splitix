export interface TrafficStats {
  uploadSpeed: number;
  downloadSpeed: number;
  totalUpload: number;
  totalDownload: number;
}

export interface ConfigFormState {
  id: string;
  name: string;
  protocol: 'vless' | 'vmess' | 'trojan' | 'shadowsocks' | 'wireguard' | 'openvpn' | 'openconnect' | 'hysteria2' | 'tuic';
  server: string;
  port: number;
  uuid: string;
  password: string;
  method: string;
  flow: string;
  network: 'tcp' | 'ws' | 'grpc';
  security: 'none' | 'tls' | 'reality';
  serverName: string;
  path: string;
  hostHeader: string;
  fingerprint: string;
  publicKey: string;
  shortId: string;
  spiderX: string;
  rawJson: string;
}

export type AppTab = 'connect' | 'configs' | 'proxies' | 'split' | 'tun_settings' | 'socks' | 'app_settings';

export type RouteTarget = 'direct' | `proxy:${string}`;

export interface RunningProxyInfo {
  id: string;
  profileId: string;
  name: string;
  protocol: string;
  server: string;
  engine: string;
  socksPort: number;
  httpPort: number;
  startedAt?: string;
  isDefault: boolean;
}

export interface WireEndpoint {
  id: string;
  target: RouteTarget;
  x1: number;
  y1: number;
}

export interface WirePath {
  id: string;
  target: RouteTarget;
  pathD: string;
}

export interface VisualAppInfo {
  name: string;
  iconType: 'chat' | 'game' | 'browser' | 'music' | 'code' | 'default';
}

export interface DnsPreset {
  id: string;
  name: string;
  primary: string;
  secondary: string;
  tag: string;
}

export interface PopularPreset {
  id: string;
  name: string;
  exe: string;
  icon: React.ComponentType<{ className?: string }>;
}
