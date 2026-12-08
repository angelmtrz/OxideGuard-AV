<script setup lang="ts">
import { computed, ref } from "vue";
import { api, asUiError, formatTime, type ServiceStatus, type UiError } from "../api";
import StateBlock from "../components/StateBlock.vue";

const props = defineProps<{ status: ServiceStatus | null; loading: boolean }>();
const emit = defineEmits<{ refresh: []; lost: [error: UiError]; "open-history": [] }>();

/** The one question this view answers: am I protected? */
const verdict = computed(() => {
  const status = props.status;
  if (!status?.signatures) {
    return { ok: false, title: "Sin firmas: no se detecta ninguna amenaza" };
  }
  if (status.signatures.stale) {
    return { ok: false, title: "Las firmas están desactualizadas" };
  }
  return { ok: true, title: "Firmas al día" };
});

const checking = ref(false);
const updateMessage = ref<string | null>(null);

async function checkForUpdates() {
  checking.value = true;
  updateMessage.value = null;
  try {
    const result = await api.checkForUpdates();
    updateMessage.value = {
      installed: `Firmas actualizadas a la versión ${result.version}`,
      up_to_date: "Las firmas ya estaban al día",
      not_configured: "No hay dirección de actualizaciones configurada",
      failed: `No se pudo actualizar: ${result.message ?? "motivo desconocido"}`,
    }[result.outcome];
    emit("refresh");
  } catch (error) {
    const failure = asUiError(error);
    if (failure.kind === "no_service" || failure.kind === "wrong_server") emit("lost", failure);
    else updateMessage.value = failure.message;
  } finally {
    checking.value = false;
  }
}
</script>

<template>
  <StateBlock v-if="loading && !status" state="loading" />
  <section v-else-if="status" class="space-y-6">
    <div
      class="flex items-start gap-4 rounded-lg border p-5"
      :class="
        verdict.ok
          ? 'border-emerald-300 bg-emerald-50 dark:border-emerald-800 dark:bg-emerald-950'
          : 'border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950'
      "
    >
      <span aria-hidden="true" class="text-2xl">{{ verdict.ok ? "✓" : "!" }}</span>
      <div>
        <h2 class="text-lg font-semibold">{{ verdict.title }}</h2>
        <p class="mt-1 text-sm">
          Protección en tiempo real: no disponible en esta versión (análisis bajo demanda).
        </p>
        <p v-if="status.signatures" class="mt-1 text-sm">
          Firmas: versión {{ status.signatures.version }},
          {{ status.signatures.rules_count.toLocaleString("es-ES") }}
          {{ status.signatures.rules_count === 1 ? "regla" : "reglas" }}, publicadas
          {{ formatTime(status.signatures.published_at) }} (hace
          {{ status.signatures.age_days }} días)
        </p>
        <p v-else class="mt-1 text-sm">No hay firmas cargadas en el servicio.</p>
      </div>
    </div>

    <div class="grid grid-cols-2 gap-4">
      <div class="rounded border border-slate-200 p-4 dark:border-slate-800">
        <h3 class="text-sm text-slate-500 dark:text-slate-400">Último análisis</h3>
        <p class="mt-1 font-semibold">{{ formatTime(status.last_scan_at) }}</p>
      </div>
      <div class="rounded border border-slate-200 p-4 dark:border-slate-800">
        <h3 class="text-sm text-slate-500 dark:text-slate-400">En cuarentena</h3>
        <p class="mt-1 font-semibold">{{ status.quarantined_items }}</p>
        <button type="button" class="mt-1 text-sm underline" @click="emit('open-history')">
          Ver cuarentena e historial
        </button>
      </div>
    </div>

    <div class="flex items-center gap-3">
      <button
        type="button"
        class="rounded bg-slate-900 px-4 py-2 text-sm text-white hover:bg-slate-700 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900"
        :disabled="checking"
        @click="checkForUpdates"
      >
        {{ checking ? "Buscando…" : "Buscar firmas nuevas" }}
      </button>
      <p v-if="updateMessage" role="status" class="text-sm">{{ updateMessage }}</p>
    </div>
  </section>
</template>
