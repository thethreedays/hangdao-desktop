import { createApp } from "vue";
import { createPinia } from "pinia";
import { createI18n } from "vue-i18n";
import App from "./App.vue";
import { messages } from "./i18n/messages";
import "./styles/mist.css";

const i18n = createI18n({
  legacy: false,
  locale: "zh",
  fallbackLocale: "en",
  messages,
});

createApp(App).use(createPinia()).use(i18n).mount("#app");
