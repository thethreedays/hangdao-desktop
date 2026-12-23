import { defineStore } from "pinia";
import { computed, ref } from "vue";
import {
  call,
  getSnapshot,
  type Flags,
  type NodeItem,
  type Settings,
  type Snapshot,
  type SubscriptionItem,
} from "../api/backend";

export const useAppStore = defineStore("app", () => {
  const snapshot = ref<Snapshot | null>(null);
  const error = ref("");
  const theme = ref<"light" | "dark">("light");
  const locale = ref("zh");
  const speed = ref<number[]>(Array.from({ length: 24 }, () => 0));
  const week = ref<number[]>(Array.from({ length: 7 }, () => 0));

  const nodes = computed(() => snapshot.value?.nodes ?? []);
  const subscriptions = computed(() => snapshot.value?.subscriptions ?? []);
  const flags = computed<Flags | undefined>(() => snapshot.value?.flags);
  const settings = computed<Settings | undefined>(() => snapshot.value?.settings);

  async function refresh() {
    snapshot.value = await getSnapshot();
    const hist = snapshot.value?.traffic_history ?? [];
    if (hist.length) {
      const rates = hist.slice(-24).map(([, up, down]) => Math.round((up + down) / 1024));
      speed.value = Array.from({ length: Math.max(0, 24 - rates.length) }, () => 0).concat(rates);
    }
  }

  async function pollTraffic() {
    try {
      const sample = await call<{ up: number; down: number }>("get_traffic");
      const kib = Math.round((sample.up + sample.down) / 1024);
      speed.value = [...speed.value.slice(1), kib];
    } catch {
      // Ignore while core is stopped or in browser preview.
    }
  }

  async function toggleProxy() {
    const next = !(snapshot.value?.flags.system_proxy ?? false);
    try {
      await call("set_system_proxy", { enabled: next });
      error.value = "";
    } catch (e) {
      error.value = String(e);
    }
    await refresh();
  }

  async function toggleTun() {
    const next = !(snapshot.value?.flags.tun ?? false);
    try {
      await call("set_tun", { enabled: next });
      error.value = "";
    } catch (e) {
      error.value = String(e);
    }
    await refresh();
  }

  async function importText(text: string) {
    await call("import_text", { text, subscriptionId: null });
    await refresh();
  }

  async function addSub(name: string, url: string) {
    await call("add_subscription", { name, url });
    await refresh();
  }

  function latencyClass(ms?: number | null) {
    if (ms == null) return "muted";
    if (ms < 180) return "latency-good";
    if (ms < 400) return "latency-mid";
    return "latency-bad";
  }

  function applyTheme() {
    document.documentElement.setAttribute("data-theme", theme.value);
  }

  return {
    snapshot,
    error,
    theme,
    locale,
    speed,
    week,
    nodes,
    subscriptions,
    flags,
    settings,
    refresh,
    pollTraffic,
    toggleProxy,
    toggleTun,
    importText,
    addSub,
    latencyClass,
    applyTheme,
  };
});

export type { NodeItem, SubscriptionItem };
