<script setup lang="ts">
import { computed } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const dnsText = computed({
  get: () => store.settings?.dns_servers.join("\n") ?? "",
  set: (v: string) => {
    if (store.snapshot) store.snapshot.settings.dns_servers = v.split(/\n+/).map((s) => s.trim()).filter(Boolean);
  },
});

async function save() {
  if (!store.settings) return;
  try {
    await call("update_settings", { settings: store.settings });
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function switchCore(core: "sing-box" | "mihomo") {
  try {
    await call("switch_core", { core });
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  }
}

async function downloadMihomo() {
  try {
    await call("download_core", { core: "mihomo" });
  } catch (e) {
    store.error = String(e);
  }
}
</script>

<template>
  <div>
    <h2>{{ t("settings") }}</h2>
    <section class="card" style="margin-bottom:12px">
      <div class="toolbar">
        <span>{{ t("language") }}</span>
        <select v-model="store.locale" style="width:160px">
          <option value="zh">简体中文</option>
          <option value="zh-TW">繁體中文</option>
          <option value="en">English</option>
          <option value="ja">日本語</option>
        </select>
        <span>{{ t("theme") }}</span>
        <select v-model="store.theme" style="width:120px">
          <option value="light">{{ t("light") }}</option>
          <option value="dark">{{ t("dark") }}</option>
        </select>
      </div>
    </section>
    <section class="card" style="margin-bottom:12px">
      <h3>{{ t("core") }}</h3>
      <div class="toolbar">
        <button class="btn" :class="{ primary: store.flags?.core === 'sing-box' }" @click="switchCore('sing-box')">sing-box 1.14.9</button>
        <button class="btn" :class="{ primary: store.flags?.core === 'mihomo' }" @click="switchCore('mihomo')">mihomo</button>
        <button class="btn" @click="downloadMihomo">下载并校验 mihomo</button>
      </div>
    </section>
    <section class="card" v-if="store.settings">
      <h3>安全 DNS（仅 DoH/DoT）</h3>
      <textarea v-model="dnsText" rows="3" />
      <label class="check"><input type="checkbox" v-model="store.snapshot!.settings.fake_ip" /> FakeIP（默认关闭）</label>
      <label class="check"><input type="checkbox" v-model="store.snapshot!.settings.lan_share" /> 局域网共享（默认关闭）</label>
      <label class="check"><input type="checkbox" v-model="store.snapshot!.settings.content_blocking" /> 网页内容拦截（广告/恶意/钓鱼）</label>
      <div class="toolbar" style="margin-top:12px">
        <button class="btn primary" @click="save">保存</button>
      </div>
      <p v-if="store.error" class="muted">{{ store.error }}</p>
    </section>
  </div>
</template>
