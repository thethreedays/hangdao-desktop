import { invoke } from "@tauri-apps/api/core";

export type CoreKind = "sing-box" | "mihomo";
export type ProxyMode = "rule" | "global" | "direct";

export interface NodeItem {
  id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  pinned?: boolean;
  favorite?: boolean;
  latency_ms?: number | null;
  region?: string | null;
  subscription_id?: string | null;
}

export interface SubscriptionItem {
  id: string;
  name: string;
  url: string;
  upload?: number | null;
  download?: number | null;
  total?: number | null;
  expire?: number | null;
}

export interface Settings {
  dns_servers: string[];
  fake_ip: boolean;
  lan_share: boolean;
  mixed_port: number;
  clash_port: number;
  intranet_cidrs: string[];
  intranet_domains: string[];
  content_blocking: boolean;
}

export interface Flags {
  system_proxy: boolean;
  tun: boolean;
  core: CoreKind;
  mode: ProxyMode;
  selected_node?: string | null;
}

export interface Snapshot {
  nodes: NodeItem[];
  subscriptions: SubscriptionItem[];
  settings: Settings;
  flags: Flags;
  logs: string[];
  service: { installed: boolean; running: boolean; message: string };
  unload_webview: boolean;
  locked: boolean;
  has_lock: boolean;
  traffic_history: [number, number, number][];
}

const fallback: Snapshot = {
  nodes: [],
  subscriptions: [],
  settings: {
    dns_servers: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    fake_ip: false,
    lan_share: false,
    mixed_port: 7890,
    clash_port: 9090,
    intranet_cidrs: [],
    intranet_domains: [],
    content_blocking: false,
  },
  flags: {
    system_proxy: false,
    tun: false,
    core: "sing-box",
    mode: "rule",
    selected_node: null,
  },
  logs: [],
  service: { installed: false, running: false, message: "preview" },
  unload_webview: true,
  locked: false,
  has_lock: false,
  traffic_history: [],
};

function inTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getSnapshot(): Promise<Snapshot> {
  if (!inTauri()) return structuredClone(fallback);
  return invoke<Snapshot>("get_snapshot");
}

export async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!inTauri()) {
    throw new Error("当前为浏览器预览，请在桌面端运行");
  }
  return invoke<T>(cmd, args);
}
