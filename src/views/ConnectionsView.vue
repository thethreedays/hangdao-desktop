<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { call } from "../api/backend";
import Icon from "../components/Icon.vue";

const { t } = useI18n();
const data = ref<any>(null);
const error = ref("");
const connections = computed(() => data.value?.connections ?? []);

async function load() {
  try {
    data.value = await call("get_connections");
    error.value = "";
  } catch (e) {
    error.value = String(e);
  }
}

async function closeOne(id?: string) {
  if (!id) return;
  try {
    await call("close_connection", { id });
    await load();
  } catch (e) {
    error.value = String(e);
  }
}

async function closeAll() {
  try {
    await call("close_all_connections");
    await load();
  } catch (e) {
    error.value = String(e);
  }
}

onMounted(load);
</script>

<template>
  <div class="page">
    <header class="page-header">
      <div class="header-title-group">
        <h2>{{ t("connections") }}</h2>
        <span class="badge mono">{{ connections.length }}</span>
      </div>
      <div class="header-actions">
        <button class="btn" @click="load">
          <Icon name="refresh" :size="14" />
          <span>刷新</span>
        </button>
        <button class="btn danger" :disabled="!connections.length" @click="closeAll">断开全部</button>
      </div>
    </header>

    <p v-if="error" class="alert-error">{{ error }}</p>

    <section class="card card-flush">
      <div v-if="connections.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>目标</th>
              <th>规则</th>
              <th>链路</th>
              <th class="th-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(c, i) in connections" :key="c.id || i">
              <td class="mono">{{ c.metadata?.host || c.metadata?.destinationIP || "—" }}</td>
              <td>
                <span class="badge mono">{{ c.rule }} {{ c.rulePayload }}</span>
              </td>
              <td class="secondary">{{ (c.chains || []).join(" → ") }}</td>
              <td class="td-right">
                <button class="btn sm ghost danger" @click="closeOne(c.id)">断开</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty-state">
        当前没有活动连接。
      </div>
    </section>
  </div>
</template>
