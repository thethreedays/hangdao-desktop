<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { call } from "../api/backend";

const { t } = useI18n();
const report = ref<any>(null);
const leak = ref<any>(null);
const exitInfo = ref<any>(null);
const raw = ref("");
const error = ref("");

async function runDiag() {
  report.value = await call("diagnostics");
}
async function runLeak() {
  leak.value = await call("leak_check");
}
async function lookup() {
  try {
    exitInfo.value = await call("manual_exit_lookup");
    error.value = "";
  } catch (e) {
    error.value = String(e);
  }
}
async function viewRaw() {
  raw.value = await call("raw_config");
}
</script>

<template>
  <div>
    <h2>{{ t("tools") }}</h2>
    <div class="grid-2">
      <section class="card">
        <h3>{{ t("diagnostics") }}</h3>
        <button class="btn primary" @click="runDiag">开始诊断</button>
        <ul v-if="report">
          <li v-for="item in report.items" :key="item.name">{{ item.ok ? "✓" : "✗" }} {{ item.name }} — {{ item.detail }}</li>
        </ul>
      </section>
      <section class="card">
        <h3>{{ t("leak") }}</h3>
        <button class="btn" @click="runLeak">检查</button>
        <p v-if="leak">{{ leak.ok ? "✓" : "✗" }} {{ leak.detail }}</p>
      </section>
      <section class="card">
        <h3>{{ t("exitIp") }}</h3>
        <p class="muted">仅在你点击后才会查询，避免后台暴露行踪。</p>
        <button class="btn" @click="lookup">查询</button>
        <p v-if="exitInfo">{{ exitInfo.ip }} · {{ exitInfo.region }}</p>
        <p v-if="error" class="muted">{{ error }}</p>
      </section>
      <section class="card">
        <h3>原始配置</h3>
        <button class="btn" @click="viewRaw">查看</button>
        <pre v-if="raw" style="white-space:pre-wrap; font-size:12px">{{ raw }}</pre>
      </section>
    </div>
  </div>
</template>
