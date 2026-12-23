<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import QRCode from "qrcode";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const q = ref("");
const hideTimeout = ref(false);
const showImport = ref(false);
const importText = ref("");
const shareId = ref<string | null>(null);
const confirmed = ref(false);
const hideName = ref(false);
const shareLink = ref("");
const qr = ref("");

const filtered = computed(() => {
  let list = [...store.nodes];
  if (q.value) list = list.filter((n) => n.name.includes(q.value) || n.server.includes(q.value));
  if (hideTimeout.value) list = list.filter((n) => n.latency_ms !== 0);
  list.sort((a, b) => Number(b.pinned) - Number(a.pinned) || (a.latency_ms ?? 9999) - (b.latency_ms ?? 9999));
  return list;
});

async function doImport() {
  try {
    await store.importText(importText.value);
    showImport.value = false;
    importText.value = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function pasteImport() {
  const text = await navigator.clipboard.readText();
  importText.value = text;
  showImport.value = true;
}

async function testOne(name: string) {
  try {
    await call<number>("test_latency", { name });
    await store.refresh();
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function selectOne(name: string) {
  try {
    await call("select_node", { name });
    await store.refresh();
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function togglePin(id: string, current?: boolean) {
  try {
    await call("pin_node", { id, pinned: !current });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}

async function toggleFavorite(id: string, current?: boolean) {
  try {
    await call("favorite_node", { id, favorite: !current });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}

async function removeNode(id: string) {
  try {
    await call("delete_node", { id });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}

async function openShare(id: string) {
  shareId.value = id;
  confirmed.value = false;
  shareLink.value = "";
  qr.value = "";
}

async function renderShare() {
  if (!shareId.value || !confirmed.value) return;
  shareLink.value = await call<string>("share_node", {
    id: shareId.value,
    confirmed: true,
    hideName: hideName.value,
  });
  qr.value = await QRCode.toDataURL(shareLink.value, { margin: 1, width: 220 });
}

async function copyLink() {
  if (shareLink.value) await navigator.clipboard.writeText(shareLink.value);
}

function onKey(e: KeyboardEvent) {
  if (e.key === "Escape") {
    showImport.value = false;
    shareId.value = null;
  }
}
onMounted(() => window.addEventListener("keydown", onKey));
onUnmounted(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div>
    <div class="toolbar">
      <h2 style="margin:0; flex:1">{{ t("nodes") }}</h2>
      <input v-model="q" placeholder="搜索节点" style="width:180px" />
      <label class="muted"><input type="checkbox" v-model="hideTimeout" /> 隐藏超时</label>
      <button class="btn primary" @click="showImport = true">+</button>
    </div>
    <section class="card">
      <table>
        <thead>
          <tr><th>名称</th><th>协议</th><th>地址</th><th>延迟</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="n in filtered" :key="n.id">
            <td>{{ n.pinned ? "📌 " : "" }}{{ n.favorite ? "★ " : "" }}{{ n.name }}</td>
            <td>{{ n.protocol }}</td>
            <td class="muted">{{ n.server }}:{{ n.port }}</td>
            <td :class="store.latencyClass(n.latency_ms)">{{ n.latency_ms ?? "—" }}</td>
            <td>
              <button class="btn ghost" @click="selectOne(n.name)">{{ store.flags?.selected_node === n.name ? "已选" : "选择" }}</button>
              <button class="btn ghost" @click="togglePin(n.id, n.pinned)">{{ n.pinned ? "取消置顶" : "置顶" }}</button>
              <button class="btn ghost" @click="toggleFavorite(n.id, n.favorite)">{{ n.favorite ? "取消收藏" : "收藏" }}</button>
              <button class="btn ghost" @click="testOne(n.name)">{{ t("latency") }}</button>
              <button class="btn ghost" @click="openShare(n.id)">{{ t("share") }}</button>
              <button class="btn ghost" @click="removeNode(n.id)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-if="!filtered.length" class="muted">暂无节点，点击 + 导入分享链接、Clash YAML 或 sing-box JSON。</p>
    </section>

    <div v-if="showImport" class="modal-mask" @click.self="showImport = false">
      <div class="card modal">
        <h3>统一导入</h3>
        <p class="muted">支持 HTTPS 订阅请到订阅页；此处可粘贴分享链接、Clash YAML、sing-box JSON。</p>
        <textarea v-model="importText" rows="8" />
        <div class="toolbar" style="margin-top:12px">
          <button class="btn" @click="pasteImport">剪贴板</button>
          <button class="btn primary" @click="doImport">{{ t("import") }}</button>
        </div>
      </div>
    </div>

    <div v-if="shareId" class="modal-mask" @click.self="shareId = null">
      <div class="card modal">
        <h3>{{ t("share") }}</h3>
        <p>{{ t("confirmShare") }}</p>
        <label><input type="checkbox" v-model="confirmed" /> 我确认导出该节点凭据</label>
        <label><input type="checkbox" v-model="hideName" /> {{ t("hideName") }}</label>
        <div class="toolbar" style="margin-top:12px">
          <button class="btn primary" :disabled="!confirmed" @click="renderShare">生成</button>
          <button class="btn" :disabled="!shareLink" @click="copyLink">{{ t("copy") }}</button>
        </div>
        <img v-if="qr" :src="qr" alt="qr" style="margin-top:12px" />
        <p v-if="shareLink" class="muted" style="word-break:break-all">{{ shareLink }}</p>
      </div>
    </div>
  </div>
</template>
