<script setup lang="ts">
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useAppStore } from "../stores/app";
import { call } from "../api/backend";

const store = useAppStore();
const { t } = useI18n();
const lockPassword = ref("");
const duressPassword = ref("");
const serviceBusy = ref(false);
const serviceInstalled = computed(() => !!store.snapshot?.service.installed);
const serviceRunning = computed(() => !!store.snapshot?.service.running);

const dnsText = computed({
  get: () => store.settings?.dns_servers.join("\n") ?? "",
  set: (v: string) => {
    if (store.snapshot) store.snapshot.settings.dns_servers = v.split(/\n+/).map((s) => s.trim()).filter(Boolean);
  },
});

const intranetDomainsText = computed({
  get: () => store.settings?.intranet_domains.join("\n") ?? "",
  set: (v: string) => {
    if (store.snapshot) store.snapshot.settings.intranet_domains = v.split(/\n+/).map((s) => s.trim()).filter(Boolean);
  },
});

const intranetCidrsText = computed({
  get: () => store.settings?.intranet_cidrs.join("\n") ?? "",
  set: (v: string) => {
    if (store.snapshot) store.snapshot.settings.intranet_cidrs = v.split(/\n+/).map((s) => s.trim()).filter(Boolean);
  },
});

async function save() {
  if (!store.settings) return;
  try {
    await call("update_settings", { settings: store.settings });
    await store.refresh();
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function applyLock() {
  if (!lockPassword.value) return;
  try {
    await call("set_app_lock", { password: lockPassword.value });
    lockPassword.value = "";
    await store.refresh();
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function applyDuress() {
  if (!duressPassword.value) return;
  try {
    await call("set_duress_password", { password: duressPassword.value });
    duressPassword.value = "";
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

async function downloadCore(core: "sing-box" | "mihomo") {
  try {
    await call("download_core", { core });
    store.error = "";
  } catch (e) {
    store.error = String(e);
  }
}

async function installService() {
  serviceBusy.value = true;
  try {
    await call("install_service");
    store.error = "";
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  } finally {
    serviceBusy.value = false;
  }
}

async function uninstallService() {
  serviceBusy.value = true;
  try {
    await call("uninstall_service");
    store.error = "";
    await store.refresh();
  } catch (e) {
    store.error = String(e);
  } finally {
    serviceBusy.value = false;
  }
}
</script>

<template>
  <div class="page">
    <header class="page-header">
      <h2>{{ t("settings") }}</h2>
    </header>

    <div class="stack">
      <section class="card">
        <div class="form-row">
          <div>
            <div class="card-section-title">{{ t("language") }}</div>
            <p class="small muted">即时切换界面显示语言。</p>
          </div>
          <select v-model="store.locale" style="width: 160px">
            <option value="zh">简体中文</option>
            <option value="zh-TW">繁體中文</option>
            <option value="en">English</option>
            <option value="ja">日本語</option>
          </select>
        </div>

        <div class="form-row">
          <div>
            <div class="card-section-title">{{ t("theme") }}</div>
            <p class="small muted">在浅色海雾纸与深色港湾板岩间切换。</p>
          </div>
          <div class="segmented">
            <button :class="{ active: store.theme === 'light' }" @click="store.theme = 'light'">{{ t("light") }}</button>
            <button :class="{ active: store.theme === 'dark' }" @click="store.theme = 'dark'">{{ t("dark") }}</button>
          </div>
        </div>
      </section>

      <section class="card stack-sm">
        <h3 class="card-section-title">{{ t("core") }}</h3>
        <div class="toolbar-between">
          <div class="segmented">
            <button :class="{ active: store.flags?.core === 'sing-box' }" @click="switchCore('sing-box')">sing-box 1.14.9</button>
            <button :class="{ active: store.flags?.core === 'mihomo' }" @click="switchCore('mihomo')">mihomo</button>
          </div>
          <div class="toolbar">
            <button class="btn" @click="downloadCore('sing-box')">下载并校验 sing-box 1.14.9</button>
            <button class="btn" @click="downloadCore('mihomo')">下载并校验 mihomo</button>
          </div>
        </div>
      </section>

      <section class="card stack-sm">
        <div class="toolbar-between">
          <div>
            <div class="toggle-title-row">
              <h3 class="card-section-title" style="margin: 0">TUN 提权服务</h3>
              <span class="badge" :class="{ good: serviceRunning, warn: serviceInstalled && !serviceRunning }">
                {{ serviceRunning ? "运行中" : serviceInstalled ? "已安装" : "未安装" }}
              </span>
            </div>
            <p class="small muted">{{ store.snapshot?.service.message || "安装一次后，开启 TUN 无需重复 UAC 授权。" }}</p>
          </div>
          <div class="toolbar">
            <button class="btn primary" :disabled="serviceBusy" @click="installService">
              {{ serviceInstalled ? "重新安装服务" : "安装提权服务" }}
            </button>
            <button v-if="serviceInstalled" class="btn danger" :disabled="serviceBusy" @click="uninstallService">
              卸载服务
            </button>
          </div>
        </div>
      </section>

      <section v-if="store.settings" class="card stack">
        <div>
          <h3 class="card-section-title">网络与安全 DNS</h3>
          <p class="small muted">仅接受 DoH 或 DoT 地址，每行一条。</p>
        </div>

        <label class="field">
          <span class="field-label">DNS 服务器</span>
          <textarea v-model="dnsText" class="mono" rows="3" />
        </label>

        <div class="stack-sm">
          <label class="check-item">
            <input v-model="store.snapshot!.settings.fake_ip" type="checkbox" />
            <span>FakeIP（默认关闭）</span>
          </label>
          <label class="check-item">
            <input v-model="store.snapshot!.settings.lan_share" type="checkbox" />
            <span>局域网共享（默认关闭）</span>
          </label>
          <label class="check-item">
            <input v-model="store.snapshot!.settings.content_blocking" type="checkbox" />
            <span>网页内容拦截（广告、恶意与钓鱼域名）</span>
          </label>
        </div>

        <div class="grid-2">
          <label class="field">
            <span class="field-label">混合端口</span>
            <input v-model.number="store.snapshot!.settings.mixed_port" type="number" class="mono" />
          </label>
          <label class="field">
            <span class="field-label">Clash API 端口</span>
            <input v-model.number="store.snapshot!.settings.clash_port" type="number" class="mono" />
          </label>
        </div>

        <div class="grid-2">
          <label class="field">
            <span class="field-label">内网直连域名（每行一个）</span>
            <textarea v-model="intranetDomainsText" class="mono" rows="3" />
          </label>
          <label class="field">
            <span class="field-label">内网直连 CIDR（每行一个）</span>
            <textarea v-model="intranetCidrsText" class="mono" rows="3" />
          </label>
        </div>

        <div class="toolbar-between">
          <span class="small muted">{{ store.error || "" }}</span>
          <button class="btn primary" @click="save">保存</button>
        </div>
      </section>

      <section class="card stack">
        <h3 class="card-section-title">安全锁与胁迫擦除</h3>
        <div class="grid-2">
          <div class="field">
            <span class="field-label">应用锁密码</span>
            <div class="toolbar" style="flex-wrap: nowrap">
              <input v-model="lockPassword" type="password" placeholder="输入密码" />
              <button class="btn" @click="applyLock">设置</button>
            </div>
          </div>
          <div class="field">
            <span class="field-label">胁迫密码</span>
            <div class="toolbar" style="flex-wrap: nowrap">
              <input v-model="duressPassword" type="password" placeholder="输入密码" />
              <button class="btn danger" @click="applyDuress">设置</button>
            </div>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>
