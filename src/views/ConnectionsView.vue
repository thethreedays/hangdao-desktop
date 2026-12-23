<script setup lang="ts">
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { call } from "../api/backend";

const { t } = useI18n();
const data = ref<any>(null);
const error = ref("");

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
  <div>
    <div class="toolbar">
      <h2 style="margin:0; flex:1">{{ t("connections") }}</h2>
      <button class="btn" @click="closeAll">断开全部</button>
      <button class="btn" @click="load">刷新</button>
    </div>
    <section class="card">
      <p v-if="error" class="muted">{{ error }}</p>
      <table v-else>
        <thead><tr><th>目标</th><th>规则</th><th>链路</th><th></th></tr></thead>
        <tbody>
          <tr v-for="(c, i) in data?.connections ?? []" :key="c.id || i">
            <td>{{ c.metadata?.host || c.metadata?.destinationIP }}</td>
            <td>{{ c.rule }} {{ c.rulePayload }}</td>
            <td>{{ (c.chains || []).join(" → ") }}</td>
            <td>
              <button class="btn ghost" @click="closeOne(c.id)">断开</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-if="!(data?.connections ?? []).length" class="muted">当前没有活动连接。</p>
    </section>
  </div>
</template>
