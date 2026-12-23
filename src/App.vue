<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "./stores/app";
import { call } from "./api/backend";
import Icon, { type IconName } from "./components/Icon.vue";
import HomeView from "./views/HomeView.vue";
import NodesView from "./views/NodesView.vue";
import SubsView from "./views/SubsView.vue";
import ConnectionsView from "./views/ConnectionsView.vue";
import ToolsView from "./views/ToolsView.vue";
import SettingsView from "./views/SettingsView.vue";
import LogsView from "./views/LogsView.vue";

const store = useAppStore();
const { t, locale } = useI18n();
const page = ref("home");
const unlockPw = ref("");
const unlockErr = ref("");
let trafficTimer: ReturnType<typeof setInterval> | null = null;

const navItems = computed<Array<{ id: string; icon: IconName; label: string }>>(() => [
  { id: "home", icon: "home", label: t("home") },
  { id: "nodes", icon: "nodes", label: t("nodes") },
  { id: "subs", icon: "subs", label: t("subs") },
  { id: "connections", icon: "connections", label: t("connections") },
  { id: "tools", icon: "tools", label: t("tools") },
  { id: "logs", icon: "logs", label: t("logs") },
  { id: "settings", icon: "settings", label: t("settings") },
]);

const isActive = computed(() => !!(store.flags?.system_proxy || store.flags?.tun));

function syncDocLang(loc: string) {
  if (loc === "zh") document.documentElement.lang = "zh-Hans";
  else if (loc === "zh-TW") document.documentElement.lang = "zh-Hant";
  else document.documentElement.lang = loc;
}

function toggleTheme() {
  store.theme = store.theme === "dark" ? "light" : "dark";
}

async function doUnlock() {
  try {
    const ok = await call<boolean>("unlock_app", { password: unlockPw.value });
    unlockPw.value = "";
    if (ok) {
      unlockErr.value = "";
      await store.refresh();
    } else {
      unlockErr.value = "密码错误";
    }
  } catch (e) {
    unlockErr.value = String(e);
  }
}

onMounted(async () => {
  store.applyTheme();
  syncDocLang(store.locale);
  try {
    await store.refresh();
  } catch {
    /* Browser preview runs without Tauri backend */
  }
  trafficTimer = setInterval(() => {
    if (!store.snapshot?.locked) void store.pollTraffic();
  }, 2000);
});

onUnmounted(() => {
  if (trafficTimer) clearInterval(trafficTimer);
});

watch(
  () => store.locale,
  (v) => {
    locale.value = v;
    syncDocLang(v);
  },
);

watch(
  () => store.theme,
  () => store.applyTheme(),
);
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark">
          <Icon name="brand" :size="18" />
        </div>
        <div class="brand-text">
          <h1>{{ t("app") }}</h1>
          <p>{{ t("tagline") }}</p>
        </div>
      </div>

      <nav class="nav-list" :aria-label="t('app')">
        <button
          v-for="item in navItems"
          :key="item.id"
          class="nav-btn"
          :class="{ active: page === item.id }"
          @click="page = item.id"
        >
          <Icon :name="item.icon" :size="16" />
          <span>{{ item.label }}</span>
        </button>
      </nav>

      <div class="sidebar-footer">
        <div class="status-indicator">
          <span class="status-dot" :class="{ online: isActive }" />
          <span class="truncate mono">{{ isActive ? (store.flags?.core ?? "sing-box") : "待机" }}</span>
        </div>
        <button
          class="icon-btn"
          :title="store.theme === 'dark' ? t('light') : t('dark')"
          :aria-label="store.theme === 'dark' ? t('light') : t('dark')"
          @click="toggleTheme"
        >
          <Icon :name="store.theme === 'dark' ? 'sun' : 'moon'" :size="16" />
        </button>
      </div>
    </aside>

    <main v-if="store.snapshot?.locked" class="main">
      <div class="lock-screen">
        <section class="card lock-card">
          <div class="lock-head">
            <div class="lock-icon">
              <Icon name="lock" :size="18" />
            </div>
            <div>
              <h2>航道已锁定</h2>
              <p class="small muted">输入应用锁或胁迫密码以继续</p>
            </div>
          </div>
          <input
            v-model="unlockPw"
            type="password"
            placeholder="密码"
            @keyup.enter="doUnlock"
          />
          <p v-if="unlockErr" class="alert-error">{{ unlockErr }}</p>
          <div class="toolbar-between">
            <span />
            <button class="btn primary" @click="doUnlock">解锁</button>
          </div>
        </section>
      </div>
    </main>

    <main v-else class="main">
      <HomeView v-if="page === 'home'" />
      <NodesView v-else-if="page === 'nodes'" />
      <SubsView v-else-if="page === 'subs'" />
      <ConnectionsView v-else-if="page === 'connections'" />
      <ToolsView v-else-if="page === 'tools'" />
      <LogsView v-else-if="page === 'logs'" />
      <SettingsView v-else />
    </main>
  </div>
</template>
