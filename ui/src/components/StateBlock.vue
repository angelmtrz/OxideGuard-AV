<script setup lang="ts">
/** The empty, loading and error states every list shares. */
defineProps<{
  state: "loading" | "empty" | "error";
  message?: string;
}>();
defineEmits<{ retry: [] }>();
</script>

<template>
  <div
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
