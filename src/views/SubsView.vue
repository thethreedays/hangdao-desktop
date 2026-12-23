<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";
import Icon from "../components/Icon.vue";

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
  <div class="page">
    <header class="page-header">
      <div class="header-title-group">
        <h2>{{ t("subs") }}</h2>
        <span class="badge mono">{{ store.subscriptions.length }}</span>
      </div>
      <button class="btn primary" @click="show = true">
        <Icon name="plus" :size="14" />
        <span>添加订阅</span>
      </button>
    </header>

    <div v-if="store.subscriptions.length" class="stack-sm">
      <section v-for="s in store.subscriptions" :key="s.id" class="card stack-sm">
        <div class="toolbar-between">
          <h3 class="card-section-title">{{ s.name }}</h3>
          <button class="btn sm" @click="refresh(s.id)">
            <Icon name="refresh" :size="13" />
            <span>更新</span>
          </button>
        </div>
        <div class="small muted mono truncate">{{ s.url }}</div>
        <div class="progress-track">
          <div class="progress-fill" :style="{ width: usage(s) + '%' }" />
        </div>
        <div class="toolbar-between small muted mono">
          <span>已用 {{ usage(s) }}%</span>
          <span>到期 {{ s.expire ?? "—" }}</span>
        </div>
      </section>
    </div>

    <section v-else class="card empty-state">
      还没有订阅。仅接受 HTTPS 地址。
    </section>

    <div v-if="show" class="modal-mask" @click.self="show = false">
      <div class="card modal">
        <div class="modal-header">
          <h3>添加订阅</h3>
          <button class="icon-btn" aria-label="关闭" @click="show = false">
            <Icon name="x" :size="16" />
          </button>
        </div>
        <div class="stack-sm">
          <label class="field">
            <span class="field-label">名称</span>
            <input v-model="name" placeholder="订阅名称" />
          </label>
          <label class="field">
            <span class="field-label">地址</span>
            <input v-model="url" class="mono" placeholder="https://example.com/sub" />
          </label>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="show = false">取消</button>
          <button class="btn primary" @click="add">保存</button>
        </div>
      </div>
    </div>
  </div>
</template>
