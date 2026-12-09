<script setup lang="ts">
import { computed, ref } from "vue";
import {
  api,
  asUiError,
  formatTime,
  isConnectionLost,
  isScanActive,
  scanKindLabel,
  type ServiceStatus,
  type UiError,
} from "../api";
import ElevatedButton from "../components/ElevatedButton.vue";
import ScanPanel from "../components/ScanPanel.vue";
import StateBlock from "../components/StateBlock.vue";

const props = defineProps<{ status: ServiceStatus | null; loading: boolean }>();
const emit = defineEmits<{ refresh: []; lost: [error: UiError]; "open-quarantine": [] }>();

interface Issue {
  text: string;
  action: "update" | "quarantine";
}

/** One line per problem, each with its action (docs/03-ui.md). */
const issues = computed<Issue[]>(() => {
  const status = props.status;
  if (!status) return [];
  const list: Issue[] = [];
  if (!status.signatures) {
    list.push({ text: "No hay firmas: no se detecta ninguna amenaza", action: "update" });
  } else if (status.signatures.stale) {
    list.push({
      text: `Las firmas tienen ${status.signatures.age_days} días`,
      action: "update",
    });
  }
  if (status.quarantined_items > 0) {
    const count = status.quarantined_items;
    list.push({
      text: `${count} ${count === 1 ? "amenaza" : "amenazas"} en cuarentena`,
      action: "quarantine",
    });
  }
  return list;
});

/** Nothing ever scanned: the first-run state invites a quick scan. */
const firstRun = computed(() => !props.status?.scan && !props.status?.last_scan_at);
const scanning = computed(() => isScanActive(props.status?.scan));

const busy = ref(false);
const message = ref<string | null>(null);
const customOpen = ref(false);
const customPaths = ref("");

async function act(action: () => Promise<unknown>, done?: string) {
  busy.value = true;
  message.value = null;
  try {
    await action();
    if (done) message.value = done;
    emit("refresh");
  } catch (error) {
    const failure = asUiError(error);
    if (isConnectionLost(failure)) emit("lost", failure);
    // Declining the elevation is not an error.
    else if (failure.kind !== "cancelled") message.value = failure.message;
  } finally {
    busy.value = false;
  }
}

function startCustom() {
  const paths = customPaths.value
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (paths.length === 0) return;
  void act(async () => {
    await api.startCustomScan(paths);
    customOpen.value = false;
    customPaths.value = "";
  });
}

async function checkForUpdates() {
  await act(async () => {
    const result = await api.checkForUpdates();
    message.value = {
      installed: `Firmas actualizadas a la versión ${result.version}`,
      up_to_date: "Las firmas ya estaban al día",
      not_configured: "No hay dirección de actualizaciones configurada",
      failed: `No se pudo actualizar: ${result.message ?? "motivo desconocido"}`,
    }[result.outcome];
  });
}

const scanStatusLabel: Record<string, string> = {
  done: "terminado",
  cancelled: "cancelado",
  failed: "interrumpido",
  running: "en curso",
  paused: "en pausa",
};
</script>

<template>
  <StateBlock v-if="loading && !status" state="loading" />
  <section v-else-if="status" class="space-y-6">
    <!-- The answer to "am I protected?" -->
    <div
      class="flex items-start gap-4 rounded-lg border p-5"
      :class="
        issues.length === 0
          ? 'border-emerald-300 bg-emerald-50 dark:border-emerald-800 dark:bg-emerald-950'
          : 'border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950'
      "
    >
      <span aria-hidden="true" class="text-2xl">{{ issues.length === 0 ? "✓" : "!" }}</span>
      <div class="min-w-0 flex-1">
        <h2 class="text-lg font-semibold">
          {{ issues.length === 0 ? "Tu equipo está protegido" : "Tu equipo necesita atención" }}
        </h2>
        <p class="mt-1 text-sm">
          Protección en tiempo real: no disponible en esta versión (análisis bajo demanda).
        </p>
        <p v-if="status.signatures" class="mt-1 text-sm">
          Firmas: versión {{ status.signatures.version }},
          {{ status.signatures.rules_count.toLocaleString("es-ES") }}
          {{ status.signatures.rules_count === 1 ? "regla" : "reglas" }}, publicadas
          {{ formatTime(status.signatures.published_at) }}
        </p>
        <ul v-if="issues.length > 0" class="mt-3 space-y-2">
          <li v-for="issue in issues" :key="issue.text" class="flex items-center justify-between gap-4 text-sm">
            <span>– {{ issue.text }}</span>
            <button
              v-if="issue.action === 'update'"
              type="button"
              class="rounded border border-slate-300 px-3 py-1 hover:bg-white disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
              :disabled="busy"
              @click="checkForUpdates"
            >
              Actualizar firmas
            </button>
            <button
              v-else
              type="button"
              class="rounded border border-slate-300 px-3 py-1 hover:bg-white dark:border-slate-700 dark:hover:bg-slate-800"
              @click="emit('open-quarantine')"
            >
              Ver cuarentena
            </button>
          </li>
        </ul>
      </div>
    </div>

    <ScanPanel
      v-if="scanning && status.scan"
      :scan="status.scan"
      :busy="busy"
      @pause="act(() => api.controlScan('pause'))"
      @resume="act(() => api.controlScan('resume'))"
      @cancel="act(() => api.controlScan('cancel'))"
    />

    <div v-else-if="firstRun" class="rounded-lg border border-slate-200 p-5 dark:border-slate-800">
      <p class="font-semibold">Todavía no has hecho ningún escaneo.</p>
      <p class="mt-1 text-sm">
        Un escaneo rápido revisa las zonas donde suele esconderse el malware y tarda unos minutos.
      </p>
      <button
        type="button"
        class="mt-4 rounded bg-slate-900 px-4 py-2 text-sm text-white hover:bg-slate-700 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900"
        :disabled="busy || !status.signatures"
        @click="act(() => api.startScan('quick'))"
      >
        Hacer el primer escaneo rápido
      </button>
    </div>

    <div v-else class="space-y-4">
      <div class="flex flex-wrap gap-3">
        <button
          type="button"
          class="rounded bg-slate-900 px-4 py-2 text-sm text-white hover:bg-slate-700 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900"
          :disabled="busy || !status.signatures"
          @click="act(() => api.startScan('quick'))"
        >
          Escaneo rápido
        </button>
        <button
          type="button"
          class="rounded border border-slate-300 px-4 py-2 text-sm hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy || !status.signatures"
          @click="act(() => api.startScan('full'))"
        >
          Completo
        </button>
        <button
          type="button"
          class="rounded border border-slate-300 px-4 py-2 text-sm hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
          :disabled="busy || !status.signatures"
          :aria-expanded="customOpen"
          @click="customOpen = !customOpen"
        >
          Personalizado…
        </button>
      </div>

      <form v-if="customOpen" class="space-y-2" @submit.prevent="startCustom">
        <label class="block text-sm">
          <span class="text-slate-600 dark:text-slate-400">Rutas a analizar, una por línea</span>
          <textarea
            v-model="customPaths"
            rows="3"
            class="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 font-mono text-sm dark:border-slate-700"
            placeholder="D:\Descargas"
          />
        </label>
        <ElevatedButton label="Analizar" :disabled="busy || !customPaths.trim()" @click="startCustom" />
      </form>

      <div class="grid grid-cols-2 gap-4">
        <div class="rounded border border-slate-200 p-4 dark:border-slate-800">
          <h3 class="text-sm text-slate-500 dark:text-slate-400">Último escaneo</h3>
          <template v-if="status.scan">
            <p class="mt-1 font-semibold">
              {{ formatTime(status.scan.finished_at ?? status.scan.started_at) }},
              {{ scanKindLabel[status.scan.kind] }}
            </p>
            <p class="text-sm">
              {{ scanStatusLabel[status.scan.status] }}:
              {{ status.scan.files_scanned.toLocaleString("es-ES") }} analizados,
              {{ status.scan.threats_found }}
              {{ status.scan.threats_found === 1 ? "amenaza" : "amenazas" }}
            </p>
          </template>
          <p v-else class="mt-1 font-semibold">{{ formatTime(status.last_scan_at) }}</p>
        </div>
        <div class="rounded border border-slate-200 p-4 dark:border-slate-800">
          <h3 class="text-sm text-slate-500 dark:text-slate-400">En cuarentena</h3>
          <p class="mt-1 font-semibold">{{ status.quarantined_items }}</p>
          <button type="button" class="mt-1 text-sm underline" @click="emit('open-quarantine')">
            Ver cuarentena e historial
          </button>
        </div>
      </div>
    </div>

    <p v-if="!status.signatures" class="text-sm text-slate-600 dark:text-slate-400">
      Para escanear hacen falta firmas.
    </p>
    <p v-if="message" role="status" class="text-sm">{{ message }}</p>
  </section>
</template>
