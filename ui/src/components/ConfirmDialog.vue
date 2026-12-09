<script setup lang="ts">
import { nextTick, onMounted, ref } from "vue";

/** A modal question. "Cancel" is the default: it has the focus and Escape
 *  closes the dialog (docs/03-ui.md). */
defineProps<{
  title: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
}>();
const emit = defineEmits<{ confirm: []; cancel: [] }>();

const cancelButton = ref<HTMLButtonElement | null>(null);
onMounted(() => nextTick(() => cancelButton.value?.focus()));
</script>

<template>
  <div
    class="fixed inset-0 z-10 flex items-center justify-center bg-black/40 p-6"
    @keydown.esc="emit('cancel')"
  >
    <div
      role="dialog"
      aria-modal="true"
      :aria-label="title"
      class="w-full max-w-lg rounded-lg border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-700 dark:bg-slate-900"
    >
      <h2 class="text-lg font-semibold">{{ title }}</h2>
      <div class="mt-3 space-y-3 text-sm">
        <slot />
      </div>
      <div class="mt-6 flex justify-end gap-3">
        <button
          ref="cancelButton"
          type="button"
          class="rounded border border-slate-300 px-4 py-2 text-sm hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy"
          @click="emit('cancel')"
        >
          Cancelar
        </button>
        <button
          type="button"
          class="rounded px-4 py-2 text-sm text-white disabled:opacity-50"
          :class="danger ? 'bg-red-700 hover:bg-red-600' : 'bg-slate-900 hover:bg-slate-700 dark:bg-slate-100 dark:text-slate-900'"
          :disabled="busy"
          @click="emit('confirm')"
        >
          {{ confirmLabel }} <span class="text-xs opacity-80">(UAC)</span>
        </button>
      </div>
    </div>
  </div>
</template>
