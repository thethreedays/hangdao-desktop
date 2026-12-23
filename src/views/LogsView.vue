<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";

const store = useAppStore();
const { t } = useI18n();
const lines = computed(() => store.snapshot?.logs ?? []);
</script>

<template>
  <div class="page">
    <header class="page-header">
      <div class="header-title-group">
        <h2>{{ t("logs") }}</h2>
        <span class="badge mono">{{ lines.length }}</span>
      </div>
      <span class="small muted">日志已脱敏 UUID、Token 与分享链接。</span>
    </header>

    <section class="card card-tight">
      <pre v-if="lines.length" class="code-panel">{{ lines.join("\n") }}</pre>
      <div v-else class="empty-state">暂无日志。</div>
    </section>
  </div>
</template>
