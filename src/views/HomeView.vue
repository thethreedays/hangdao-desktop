<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const proxyOn = computed(() => !!store.flags?.system_proxy);
const tunOn = computed(() => !!store.flags?.tun);
const points = computed(() =>
  store.speed
    .map((v, i) => `${(i / (store.speed.length - 1)) * 100},${70 - v}`)
    .join(" "),
);

async function setMode(mode: "rule" | "global" | "direct") {
  try {
    await call("set_mode", { mode });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}
</script>

<template>
  <div>
    <div class="toolbar">
      <h2 style="margin:0; flex:1">{{ t("home") }}</h2>
      <button class="btn" :class="{ primary: store.flags?.mode === 'rule' }" @click="setMode('rule')">{{ t("rule") }}</button>
      <button class="btn" :class="{ primary: store.flags?.mode === 'global' }" @click="setMode('global')">{{ t("global") }}</button>
      <button class="btn" :class="{ primary: store.flags?.mode === 'direct' }" @click="setMode('direct')">{{ t("direct") }}</button>
    </div>
    <div class="grid-2">
      <section class="card toggle-card">
        <div>
          <h3>{{ t("systemProxy") }}</h3>
          <p>{{ t("systemProxyHint") }}</p>
        </div>
        <button class="switch" :class="{ on: proxyOn }" role="switch" :aria-checked="proxyOn" :aria-label="t('systemProxy')" @click="store.toggleProxy()"><i /></button>
      </section>
      <section class="card toggle-card">
        <div>
          <h3>{{ t("tun") }}</h3>
          <p>{{ t("tunHint") }}</p>
        </div>
        <button class="switch" :class="{ on: tunOn }" role="switch" :aria-checked="tunOn" :aria-label="t('tun')" @click="store.toggleTun()"><i /></button>
      </section>
    </div>
    <p v-if="store.error" class="muted" style="margin-top:12px">{{ store.error }}</p>
    <div class="grid-2" style="margin-top:16px">
      <section class="card">
        <h3 style="margin-top:0">实时速率</h3>
        <svg class="spark" viewBox="0 0 100 72" preserveAspectRatio="none">
          <polyline fill="none" stroke="currentColor" stroke-width="2" :points="points" />
        </svg>
      </section>
      <section class="card">
        <h3 style="margin-top:0">近 7 日流量</h3>
        <div class="bars">
          <span v-for="(v, i) in store.week" :key="i" :style="{ height: v * 3 + 'px' }" />
        </div>
      </section>
    </div>
    <section class="card" style="margin-top:16px">
      <div class="muted">当前内核 {{ store.flags?.core }} · 节点 {{ store.nodes.length }} · 服务 {{ store.snapshot?.service.message }}</div>
    </section>
  </div>
</template>
