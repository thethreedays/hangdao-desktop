<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const installingService = ref(false);

const proxyOn = computed(() => !!store.flags?.system_proxy);
const tunOn = computed(() => !!store.flags?.tun);
const serviceInstalled = computed(() => !!store.snapshot?.service.installed);
const activeMode = computed(() => store.flags?.mode ?? "rule");

const CHART_W = 400;
const CHART_H = 140;
const PAD_TOP = 12;
const PAD_BOTTOM = 12;

const maxSpeed = computed(() => Math.max(10, ...store.speed));
const currentSpeed = computed(() => store.speed[store.speed.length - 1] ?? 0);
const peakSpeed = computed(() => Math.max(0, ...store.speed));

const chartCoords = computed(() => {
  const len = Math.max(1, store.speed.length - 1);
  const usableH = CHART_H - PAD_TOP - PAD_BOTTOM;
  const max = maxSpeed.value;
  return store.speed.map((v, i) => {
    const x = (i / len) * CHART_W;
    const y = PAD_TOP + usableH - (Math.max(0, v) / max) * usableH;
    return [Number(x.toFixed(1)), Number(y.toFixed(1))] as const;
  });
});

const linePoints = computed(() => chartCoords.value.map(([x, y]) => `${x},${y}`).join(" "));

const areaPoints = computed(() => {
  if (!chartCoords.value.length) return "";
  const baseline = CHART_H - PAD_BOTTOM;
  return `0,${baseline} ${linePoints.value} ${CHART_W},${baseline}`;
});

const maxWeek = computed(() => Math.max(0, ...store.week));
const weekTotal = computed(() => store.week.reduce((sum, v) => sum + v, 0));
const weekLabels = ["-6d", "-5d", "-4d", "-3d", "-2d", "昨日", "今日"];

function barHeightPct(v: number) {
  if (maxWeek.value <= 0 || v <= 0) return 4;
  return Math.max(6, Math.round((v / maxWeek.value) * 100));
}

async function setMode(mode: "rule" | "global" | "direct") {
  try {
    await call("set_mode", { mode });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}

async function installService() {
  installingService.value = true;
  try {
    await call("install_service");
    store.error = "";
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  } finally {
    installingService.value = false;
  }
}
</script>

<template>
  <div class="page">
    <header class="page-header">
      <h2>{{ t("home") }}</h2>
      <div class="segmented" role="group" aria-label="routing mode">
        <button :class="{ active: activeMode === 'rule' }" @click="setMode('rule')">{{ t("rule") }}</button>
        <button :class="{ active: activeMode === 'global' }" @click="setMode('global')">{{ t("global") }}</button>
        <button :class="{ active: activeMode === 'direct' }" @click="setMode('direct')">{{ t("direct") }}</button>
      </div>
    </header>

    <div class="grid-2">
      <section class="card toggle-card">
        <div class="toggle-meta">
          <div class="toggle-title-row">
            <h3>{{ t("systemProxy") }}</h3>
            <span class="badge" :class="{ good: proxyOn }">{{ proxyOn ? "运行中" : "已关闭" }}</span>
          </div>
          <p>{{ t("systemProxyHint") }}</p>
        </div>
        <button
          class="switch"
          :class="{ on: proxyOn }"
          role="switch"
          :aria-checked="proxyOn"
          :aria-label="t('systemProxy')"
          @click="store.toggleProxy()"
        >
          <i />
        </button>
      </section>

      <section class="card toggle-card">
        <div class="toggle-meta">
          <div class="toggle-title-row">
            <h3>{{ t("tun") }}</h3>
            <span class="badge" :class="{ good: tunOn }">{{ tunOn ? "运行中" : "已关闭" }}</span>
          </div>
          <p>{{ t("tunHint") }}</p>
          <div v-if="!serviceInstalled" style="margin-top: 6px">
            <button class="btn sm" :disabled="installingService" @click="installService">
              {{ installingService ? "安装中..." : "安装提权服务" }}
            </button>
          </div>
        </div>
        <button
          class="switch"
          :class="{ on: tunOn }"
          role="switch"
          :aria-checked="tunOn"
          :aria-label="t('tun')"
          @click="store.toggleTun()"
        >
          <i />
        </button>
      </section>
    </div>

    <p v-if="store.error" class="alert-error">{{ store.error }}</p>

    <div class="stat-strip">
      <section class="card stat-card">
        <span class="stat-label">当前节点</span>
        <span class="stat-value">{{ store.flags?.selected_node || "未选择" }}</span>
      </section>
      <section class="card stat-card">
        <span class="stat-label">可用节点</span>
        <span class="stat-value num">{{ store.nodes.length }}</span>
      </section>
      <section class="card stat-card">
        <span class="stat-label">内核引擎</span>
        <span class="stat-value mono">{{ store.flags?.core || "sing-box" }}</span>
      </section>
      <section class="card stat-card">
        <span class="stat-label">提权服务</span>
        <span class="stat-value">{{ store.snapshot?.service.message || "未连接" }}</span>
      </section>
    </div>

    <div class="grid-asymmetric">
      <section class="card">
        <div class="card-head">
          <h3>实时速率</h3>
          <div class="chart-stats">
            <span class="chart-figure mono">{{ currentSpeed }}<span class="chart-unit">KiB/s</span></span>
            <span class="small muted mono">峰值 {{ peakSpeed }} KiB/s</span>
          </div>
        </div>
        <svg class="chart-svg" :viewBox="`0 0 ${CHART_W} ${CHART_H}`" preserveAspectRatio="none" aria-label="实时速率曲线">
          <line class="chart-grid" x1="0" :y1="PAD_TOP" :x2="CHART_W" :y2="PAD_TOP" />
          <line class="chart-grid" x1="0" :y1="CHART_H / 2" :x2="CHART_W" :y2="CHART_H / 2" />
          <line class="chart-grid" x1="0" :y1="CHART_H - PAD_BOTTOM" :x2="CHART_W" :y2="CHART_H - PAD_BOTTOM" />
          <polygon class="chart-area" :points="areaPoints" />
          <polyline class="chart-line" :points="linePoints" />
        </svg>
      </section>

      <section class="card">
        <div class="card-head">
          <h3>近 7 日流量</h3>
          <span class="small muted mono">{{ weekTotal }} MiB</span>
        </div>
        <div class="week-bars">
          <div v-for="(v, i) in store.week" :key="i" class="week-col">
            <div class="week-track">
              <div
                class="week-bar"
                :class="{ 'is-empty': v <= 0 }"
                :style="{ height: barHeightPct(v) + '%' }"
                :title="`${weekLabels[i]}: ${v} MiB`"
              />
            </div>
            <span class="week-label">{{ weekLabels[i] }}</span>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>
