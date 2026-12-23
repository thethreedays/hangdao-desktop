<script setup lang="ts">
export type IconName =
  | "brand"
  | "home"
  | "nodes"
  | "subs"
  | "connections"
  | "tools"
  | "logs"
  | "settings"
  | "plus"
  | "search"
  | "refresh"
  | "pin"
  | "star"
  | "share"
  | "copy"
  | "trash"
  | "check"
  | "x"
  | "shield"
  | "lock"
  | "sliders"
  | "activity"
  | "sun"
  | "moon";

withDefaults(
  defineProps<{
    name: IconName;
    size?: number;
  }>(),
  { size: 16 },
);
</script>

<template>
  <svg
    class="icon"
    :width="size"
    :height="size"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.5"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <!-- Flat geometric channel/compass mark -->
    <template v-if="name === 'brand'">
      <path d="M5 17.5 12 4.5l7 13" />
      <path d="M8.5 17.5 12 10.5l3.5 7" />
      <path d="M4 17.5h16" />
    </template>

    <template v-else-if="name === 'home'">
      <path d="M4 10.5 12 4l8 6.5" />
      <path d="M6.5 9.5v9.5h11V9.5" />
      <path d="M10 19v-5h4v5" />
    </template>

    <template v-else-if="name === 'nodes'">
      <rect x="4" y="4.5" width="4" height="4" rx="1" />
      <rect x="4" y="10" width="4" height="4" rx="1" />
      <rect x="4" y="15.5" width="4" height="4" rx="1" />
      <path d="M11 6.5h9M11 12h9M11 17.5h9" />
    </template>

    <template v-else-if="name === 'subs'">
      <rect x="4.5" y="7" width="12.5" height="12.5" rx="2" />
      <path d="M8.5 4.5h10a1.5 1.5 0 0 1 1.5 1.5v10" />
      <path d="M7.5 11.5h6.5M7.5 15h4.5" />
    </template>

    <template v-else-if="name === 'connections'">
      <path d="M7 18V6M4.5 8.5 7 6l2.5 2.5" />
      <path d="M17 6v12M14.5 15.5 17 18l2.5-2.5" />
    </template>

    <template v-else-if="name === 'tools'">
      <path d="M14.5 6.5a4 4 0 0 0-5.1 5.1L5 16l3 3 4.4-4.4a4 4 0 0 0 5.1-5.1L15 12l-3-3 2.5-2.5Z" />
    </template>

    <template v-else-if="name === 'logs'">
      <rect x="5" y="4" width="14" height="16" rx="2" />
      <path d="M8.5 8.5h7M8.5 12h7M8.5 15.5h4.5" />
    </template>

    <template v-else-if="name === 'settings'">
      <path d="M4 7h10M18 7h2M4 12h4M12 12h8M4 17h12M20 17h0" />
      <circle cx="16" cy="7" r="2" />
      <circle cx="10" cy="12" r="2" />
      <circle cx="18" cy="17" r="2" />
    </template>

    <template v-else-if="name === 'plus'">
      <path d="M12 5v14M5 12h14" />
    </template>

    <template v-else-if="name === 'search'">
      <circle cx="11" cy="11" r="6" />
      <path d="m15.5 15.5 4 4" />
    </template>

    <template v-else-if="name === 'refresh'">
      <path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3L19.5 9" />
      <path d="M19.5 4.5V9H15" />
    </template>

    <template v-else-if="name === 'pin'">
      <path d="M9.5 4.5h5l-1 5 3 2.5v1.5h-9V12l3-2.5-1-5Z" />
      <path d="M12 13.5V20" />
    </template>

    <template v-else-if="name === 'star'">
      <path d="m12 4 2.4 4.9 5.4.8-3.9 3.8.9 5.3L12 16.3l-4.8 2.5.9-5.3-3.9-3.8 5.4-.8L12 4Z" />
    </template>

    <template v-else-if="name === 'share'">
      <path d="M12 15V4.5M8.5 8 12 4.5 15.5 8" />
      <path d="M6 12.5v5.5a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2v-5.5" />
    </template>

    <template v-else-if="name === 'copy'">
      <rect x="9" y="9" width="10.5" height="10.5" rx="2" />
      <path d="M15 9V6.5a2 2 0 0 0-2-2H6.5a2 2 0 0 0-2 2V13a2 2 0 0 0 2 2H9" />
    </template>

    <template v-else-if="name === 'trash'">
      <path d="M5 7h14M9.5 7V5h5v2M7 7l1 12h8l1-12" />
    </template>

    <template v-else-if="name === 'check'">
      <path d="m5.5 12.5 4.2 4.2 8.8-9.2" />
    </template>

    <template v-else-if="name === 'x'">
      <path d="M6.5 6.5 17.5 17.5M17.5 6.5 6.5 17.5" />
    </template>

    <template v-else-if="name === 'shield'">
      <path d="M12 3.5 19 6.3v5.4c0 4.3-2.9 7.6-7 8.8-4.1-1.2-7-4.5-7-8.8V6.3L12 3.5Z" />
      <path d="m9.2 12 2 2 3.8-4" />
    </template>

    <template v-else-if="name === 'lock'">
      <rect x="5.5" y="10.5" width="13" height="9" rx="2" />
      <path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" />
    </template>

    <template v-else-if="name === 'sliders'">
      <path d="M6 20v-6M6 10V4M12 20v-9M12 7V4M18 20v-4M18 12V4" />
      <path d="M3.5 14h5M9.5 7h5M15.5 16h5" />
    </template>

    <template v-else-if="name === 'activity'">
      <path d="M3.5 12h3.5l2.5-6 4 12 2.5-6h4.5" />
    </template>

    <template v-else-if="name === 'sun'">
      <circle cx="12" cy="12" r="3.8" />
      <path d="M12 3.5v2M12 18.5v2M3.5 12h2M18.5 12h2M6 6l1.4 1.4M16.6 16.6 18 18M18 6l-1.4 1.4M7.4 16.6 6 18" />
    </template>

    <template v-else-if="name === 'moon'">
      <path d="M19 14.5A7.5 7.5 0 1 1 9.5 5a6 6 0 0 0 9.5 9.5Z" />
    </template>
  </svg>
</template>
