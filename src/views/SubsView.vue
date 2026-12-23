<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const show = ref(false);
const name = ref("");
const url = ref("");

function usage(sub: { upload?: number | null; download?: number | null; total?: number | null }) {
  const used = (sub.upload ?? 0) + (sub.download ?? 0);
  const total = sub.total ?? 0;
  if (!total) return 0;
  return Math.min(100, Math.round((used / total) * 100));
}

async function add() {
  try {
    await store.addSub(name.value, url.value);
    show.value = false;
    name.value = "";
    url.value = "";
  } catch (e) {
    store.error = String(e);
  }
}

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape") show.value = false;
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));

async function refresh(id: string) {
  try {
    await call("refresh_subscription", { id });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}
</script>

<template>
  <div>
    <div class="toolbar">
      <h2 style="margin:0; flex:1">{{ t("subs") }}</h2>
      <button class="btn primary" @click="show = true">+</button>
    </div>
    <section v-for="s in store.subscriptions" :key="s.id" class="card" style="margin-bottom:12px">
      <div class="toolbar">
        <strong style="flex:1">{{ s.name }}</strong>
        <button class="btn" @click="refresh(s.id)">更新</button>
      </div>
      <div class="muted">{{ s.url }}</div>
      <div style="margin-top:10px; height:8px; background:var(--mist-bg-2); border-radius:99px; overflow:hidden">
        <div :style="{ width: usage(s) + '%', height: '100%', background: 'var(--mist-accent)' }" />
      </div>
      <div class="muted" style="margin-top:6px">已用 {{ usage(s) }}% · 到期 {{ s.expire ?? "—" }}</div>
    </section>
    <p v-if="!store.subscriptions.length" class="muted">还没有订阅。仅接受 HTTPS 地址。</p>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="card modal">
        <h3>添加订阅</h3>
        <input v-model="name" placeholder="名称" style="margin-bottom:8px" />
        <input v-model="url" placeholder="https://..." />
        <div class="toolbar" style="margin-top:12px">
          <button class="btn primary" @click="add">保存</button>
        </div>
      </div>
    </div>
  </div>
</template>
