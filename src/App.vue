<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "./stores/app";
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

onMounted(async () => {
  store.applyTheme();
  try {
    await store.refresh();
  } catch {
    /* 浏览器预览可忽略 */
  }
});

watch(
  () => store.locale,
  (v) => {
    locale.value = v;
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
        <div class="brand-mark" />
        <div>
          <h1>{{ t("app") }}</h1>
          <p>{{ t("tagline") }}</p>
        </div>
      </div>
      <button class="nav-btn" :class="{ active: page === 'home' }" @click="page = 'home'">{{ t("home") }}</button>
      <button class="nav-btn" :class="{ active: page === 'nodes' }" @click="page = 'nodes'">{{ t("nodes") }}</button>
      <button class="nav-btn" :class="{ active: page === 'subs' }" @click="page = 'subs'">{{ t("subs") }}</button>
      <button class="nav-btn" :class="{ active: page === 'connections' }" @click="page = 'connections'">{{ t("connections") }}</button>
      <button class="nav-btn" :class="{ active: page === 'tools' }" @click="page = 'tools'">{{ t("tools") }}</button>
      <button class="nav-btn" :class="{ active: page === 'logs' }" @click="page = 'logs'">{{ t("logs") }}</button>
      <button class="nav-btn" :class="{ active: page === 'settings' }" @click="page = 'settings'">{{ t("settings") }}</button>
    </aside>
    <main class="main">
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
