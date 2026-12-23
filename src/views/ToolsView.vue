<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { call } from "../api/backend";
import Icon from "../components/Icon.vue";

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
  <div class="page">
    <header class="page-header">
      <h2>{{ t("tools") }}</h2>
    </header>

    <div class="grid-2">
      <section class="card stack-sm">
        <div class="toolbar-between">
          <h3 class="card-section-title">{{ t("diagnostics") }}</h3>
          <button class="btn primary sm" @click="runDiag">开始诊断</button>
        </div>
        <p v-if="!report" class="small muted">检查内核、配置、网络与提权服务状态。</p>
        <ul v-else class="diag-list">
          <li v-for="item in report.items" :key="item.name" class="diag-item">
            <Icon :name="item.ok ? 'check' : 'x'" :size="14" :class="item.ok ? 'diag-ok' : 'diag-fail'" />
            <div>
              <strong>{{ item.name }}</strong>
              <span class="muted"> · {{ item.detail }}</span>
            </div>
          </li>
        </ul>
      </section>

      <section class="card stack-sm">
        <div class="toolbar-between">
          <h3 class="card-section-title">{{ t("leak") }}</h3>
          <button class="btn sm" @click="runLeak">开始检查</button>
        </div>
        <p v-if="!leak" class="small muted">检测 DNS 与 IP 是否绕过隧道。</p>
        <div v-else class="diag-item">
          <Icon :name="leak.ok ? 'check' : 'x'" :size="14" :class="leak.ok ? 'diag-ok' : 'diag-fail'" />
          <span>{{ leak.detail }}</span>
        </div>
      </section>

      <section class="card stack-sm">
        <div class="toolbar-between">
          <h3 class="card-section-title">{{ t("exitIp") }}</h3>
          <button class="btn sm" @click="lookup">查询</button>
        </div>
        <p class="small muted">仅在你点击后才会发起查询，避免后台暴露行踪。</p>
        <div v-if="exitInfo" class="code-panel">{{ exitInfo.ip }} · {{ exitInfo.region }}</div>
        <p v-if="error" class="alert-error">{{ error }}</p>
      </section>

      <section class="card stack-sm">
        <div class="toolbar-between">
          <h3 class="card-section-title">原始配置</h3>
          <button class="btn sm" @click="viewRaw">查看</button>
        </div>
        <p v-if="!raw" class="small muted">查看当前生成的脱敏运行时配置。</p>
        <pre v-else class="code-panel">{{ raw }}</pre>
      </section>
    </div>
  </div>
</template>
