<script setup lang="ts">
/** Marks an action that needs an administrator: Windows asks first. */
defineProps<{ label: string; disabled?: boolean }>();
defineEmits<{ click: [] }>();
</script>

<template>
  <button
    type="button"
    class="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
    :disabled="disabled"
    :title="`${label}: requiere permiso de administrador`"
    @click="$emit('click')"
  >
    {{ label }} <span class="text-xs text-slate-500 dark:text-slate-400">(UAC)</span>
  </button>
</template>
