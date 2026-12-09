<script setup lang="ts">
import { formatDuration, scanKindLabel, type ScanInfo } from "../api";

/** A scan in progress (docs/03-ui.md, "escaneo en curso"). */
defineProps<{ scan: ScanInfo; busy: boolean }>();
defineEmits<{ pause: []; resume: []; cancel: [] }>();
</script>

<template>
  <section
    aria-live="polite"
    class="rounded-lg border border-sky-300 bg-sky-50 p-5 dark:border-sky-800 dark:bg-sky-950"
  >
    <div class="flex items-center justify-between gap-4">
      <h2 class="font-semibold">
        Escaneo {{ scanKindLabel[scan.kind] }}
        {{ scan.status === "paused" ? "en pausa" : "en curso" }}
      </h2>
      <div class="flex gap-2">
        <button
          v-if="scan.status === 'running'"
          type="button"
          class="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-white disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy"
          @click="$emit('pause')"
        >
          Pausar
        </button>
        <button
          v-else
          type="button"
          class="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-white disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy"
          @click="$emit('resume')"
        >
          Reanudar
        </button>
        <button
          type="button"
          class="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-white disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy"
          @click="$emit('cancel')"
        >
          Cancelar
        </button>
      </div>
    </div>

    <!-- The total is not known in advance, so the bar shows activity, not a
         percentage. -->
    <div
      class="mt-3 h-2 overflow-hidden rounded bg-sky-100 dark:bg-sky-900"
      role="progressbar"
      aria-label="Progreso del escaneo"
    >
      <div
        class="h-full w-1/3 rounded bg-sky-500"
        :class="scan.status === 'running' ? 'animate-pulse' : 'opacity-40'"
      />
    </div>
    <p v-if="scan.current_path" class="mt-2 truncate text-sm" :title="scan.current_path">
      {{ scan.current_path }}
    </p>
    <p class="mt-1 text-sm">
      {{ scan.files_scanned.toLocaleString("es-ES") }} archivos analizados,
      {{ scan.threats_found }} {{ scan.threats_found === 1 ? "amenaza" : "amenazas" }},
      {{ formatDuration(scan.elapsed_seconds) }} transcurridos
    </p>
    <p class="mt-3 text-sm text-slate-600 dark:text-slate-400">
      Puedes cerrar esta ventana: el escaneo continúa.
    </p>
  </section>
</template>
