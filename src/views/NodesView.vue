<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import QRCode from "qrcode";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";
import Icon from "../components/Icon.vue";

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
  if (q.value) {
    const query = q.value.toLowerCase();
    list = list.filter((n) => n.name.toLowerCase().includes(query) || n.server.toLowerCase().includes(query));
  }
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
  try {
    const text = await navigator.clipboard.readText();
    importText.value = text;
    showImport.value = true;
  } catch (e) {
    store.error = String(e);
  }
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

function openShare(id: string) {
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
  qr.value = await QRCode.toDataURL(shareLink.value, { margin: 1, width: 200 });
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
  <div class="page">
    <header class="page-header">
      <div class="header-title-group">
        <h2>{{ t("nodes") }}</h2>
        <span class="badge mono">{{ filtered.length }}</span>
      </div>
      <div class="header-actions">
        <div class="search-box">
          <Icon name="search" :size="14" />
          <input v-model="q" placeholder="搜索节点" />
        </div>
        <label class="check-row">
          <input v-model="hideTimeout" type="checkbox" />
          <span>隐藏超时</span>
        </label>
        <button class="btn primary" @click="showImport = true">
          <Icon name="plus" :size="14" />
          <span>导入节点</span>
        </button>
      </div>
    </header>

    <section class="card card-flush">
      <div v-if="filtered.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>节点</th>
              <th>协议</th>
              <th>地址</th>
              <th class="th-right">延迟</th>
              <th class="th-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="n in filtered"
              :key="n.id"
              :class="{ 'active-row': store.flags?.selected_node === n.name }"
            >
              <td>
                <div class="node-cell">
                  <Icon v-if="n.pinned" name="pin" :size="13" class="node-icon" />
                  <Icon v-if="n.favorite" name="star" :size="13" class="node-icon-star" />
                  <span>{{ n.name }}</span>
                  <span v-if="store.flags?.selected_node === n.name" class="badge accent">当前</span>
                </div>
              </td>
              <td>
                <span class="badge mono">{{ n.protocol }}</span>
              </td>
              <td class="mono muted">{{ n.server }}:{{ n.port }}</td>
              <td class="td-right">
                <span class="latency-badge" :class="store.latencyClass(n.latency_ms)">
                  {{ n.latency_ms != null ? `${n.latency_ms} ms` : "—" }}
                </span>
              </td>
              <td class="td-right">
                <div class="row-actions">
                  <button
                    class="btn sm ghost"
                    :class="{ 'active-state': store.flags?.selected_node === n.name }"
                    @click="selectOne(n.name)"
                  >
                    {{ store.flags?.selected_node === n.name ? "已选" : "选择" }}
                  </button>
                  <button class="btn sm ghost" @click="togglePin(n.id, n.pinned)">
                    {{ n.pinned ? "取消置顶" : "置顶" }}
                  </button>
                  <button class="btn sm ghost" @click="toggleFavorite(n.id, n.favorite)">
                    {{ n.favorite ? "取消收藏" : "收藏" }}
                  </button>
                  <button class="btn sm ghost" @click="testOne(n.name)">{{ t("latency") }}</button>
                  <button class="btn sm ghost" @click="openShare(n.id)">{{ t("share") }}</button>
                  <button class="btn sm ghost danger" @click="removeNode(n.id)">删除</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty-state">
        暂无节点，点击右上角「导入节点」粘贴分享链接、Clash YAML 或 sing-box JSON。
      </div>
    </section>

    <div v-if="showImport" class="modal-mask" @click.self="showImport = false">
      <div class="card modal">
        <div class="modal-header">
          <h3>统一导入</h3>
          <button class="icon-btn" aria-label="关闭" @click="showImport = false">
            <Icon name="x" :size="16" />
          </button>
        </div>
        <p class="small secondary">HTTPS 订阅请到订阅页添加；此处可粘贴分享链接、Clash YAML 或 sing-box JSON。</p>
        <textarea v-model="importText" class="mono" rows="8" placeholder="vless://... 或 JSON/YAML" />
        <div class="modal-footer">
          <button class="btn" @click="pasteImport">读取剪贴板</button>
          <button class="btn" @click="showImport = false">取消</button>
          <button class="btn primary" @click="doImport">{{ t("import") }}</button>
        </div>
      </div>
    </div>

    <div v-if="shareId" class="modal-mask" @click.self="shareId = null">
      <div class="card modal">
        <div class="modal-header">
          <h3>{{ t("share") }}</h3>
          <button class="icon-btn" aria-label="关闭" @click="shareId = null">
            <Icon name="x" :size="16" />
          </button>
        </div>
        <p class="small secondary">{{ t("confirmShare") }}</p>
        <div class="stack-sm">
          <label class="check-item">
            <input v-model="confirmed" type="checkbox" />
            <span>我确认导出该节点凭据</span>
          </label>
          <label class="check-item">
            <input v-model="hideName" type="checkbox" />
            <span>{{ t("hideName") }}</span>
          </label>
        </div>
        <div v-if="qr" class="qr-frame">
          <img :src="qr" alt="节点分享二维码" width="200" height="200" />
        </div>
        <pre v-if="shareLink" class="code-panel">{{ shareLink }}</pre>
        <div class="modal-footer">
          <button class="btn" :disabled="!shareLink" @click="copyLink">
            <Icon name="copy" :size="14" />
            <span>{{ t("copy") }}</span>
          </button>
          <button class="btn primary" :disabled="!confirmed" @click="renderShare">生成二维码</button>
        </div>
      </div>
    </div>
  </div>
</template>
