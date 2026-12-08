<script setup lang="ts">
import type { UiError } from "../api";

defineProps<{ error: UiError }>();
defineEmits<{ retry: [] }>();
</script>

<!-- The only error shown as "not protected": the interface cannot claim
     otherwise (docs/03-ui.md). -->
<template>
  <section
    role="alert"
    class="rounded-lg border border-red-300 bg-red-50 p-6 dark:border-red-800 dark:bg-red-950"
  >
    <h2 class="flex items-center gap-2 text-lg font-semibold">
      <span aria-hidden="true">✕</span>
      <template v-if="error.kind === 'wrong_server'">
        El canal del servicio no lo sirve OxideGuard
      </template>
      <template v-else>No se puede contactar con el servicio de OxideGuard</template>
    </h2>
    <p class="mt-2">La protección puede no estar funcionando.</p>
    <p v-if="error.kind === 'wrong_server'" class="mt-2">
      Otro programa ocupa el canal del servicio. No se le envía nada.
    </p>
    <button
      type="button"
      class="mt-4 rounded bg-slate-900 px-4 py-2 text-sm text-white hover:bg-slate-700 dark:bg-slate-100 dark:text-slate-900"
      @click="$emit('retry')"
    >
      Reintentar
    </button>
    <p class="mt-4 text-xs text-slate-600 dark:text-slate-400">Detalle: {{ error.message }}</p>
  </section>
</template>
