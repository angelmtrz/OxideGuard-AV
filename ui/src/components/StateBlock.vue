<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";

/** The empty, loading and error states every list shares. */
const props = defineProps<{
  state: "loading" | "empty" | "error";
  message?: string;
}>();
defineEmits<{ retry: [] }>();

// The loading placeholders only appear after 200 ms, so a quick answer
// does not make the view flicker (docs/03-ui.md).
const showLoading = ref(false);
let timer: number | undefined;
onMounted(() => {
  if (props.state === "loading") {
    timer = window.setTimeout(() => (showLoading.value = true), 200);
  }
});
onUnmounted(() => window.clearTimeout(timer));
</script>

<template>
  <div
    v-if="state !== 'loading' || showLoading"
    class="rounded border border-dashed border-slate-300 p-6 text-sm text-slate-600 dark:border-slate-700 dark:text-slate-400"
    :role="state === 'error' ? 'alert' : 'status'"
    :aria-busy="state === 'loading'"
  >
    <template v-if="state === 'loading'">
      <div class="h-3 w-2/3 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
      <div class="mt-2 h-3 w-1/2 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
      <span class="sr-only">Cargando…</span>
    </template>
    <template v-else-if="state === 'empty'">{{ message }}</template>
    <template v-else>
      <p>{{ message }}</p>
      <button type="button" class="mt-2 underline" @click="$emit('retry')">Reintentar</button>
    </template>
  </div>
</template>
