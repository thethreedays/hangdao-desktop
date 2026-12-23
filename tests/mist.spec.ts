import { describe, expect, it } from "vitest";
import { messages } from "../src/i18n/messages";
import { mount } from "@vue/test-utils";
import { createPinia } from "pinia";
import { createI18n } from "vue-i18n";
import HomeView from "../src/views/HomeView.vue";

describe("i18n", () => {
  it("covers four locales", () => {
    expect(Object.keys(messages)).toEqual(["zh", "zh-TW", "en", "ja"]);
    expect(messages.zh.systemProxy).toBe("系统代理");
  });
});

describe("home toggles", () => {
  it("renders independent system proxy and tun switches", () => {
    const i18n = createI18n({ legacy: false, locale: "zh", messages });
    const wrapper = mount(HomeView, {
      global: { plugins: [createPinia(), i18n] },
    });
    expect(wrapper.text()).toContain("系统代理");
    expect(wrapper.text()).toContain("TUN 模式");
    expect(wrapper.findAll(".switch").length).toBe(2);
  });
});
