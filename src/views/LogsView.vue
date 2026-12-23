<script setup lang="ts">
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
const store = useAppStore();
const { t } = useI18n();
</script>

<template>
  <div>
    <h2>{{ t("logs") }}</h2>
    <section class="card">
      <p class="muted">日志已脱敏 UUID、Token 与分享链接。</p>
      <pre style="white-space:pre-wrap">{{ (store.snapshot?.logs ?? []).join("\n") || "暂无日志" }}</pre>
    </section>
  </div>
</template>
