<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import {
  api,
  asUiError,
  formatSize,
  formatTime,
  isConnectionLost,
  type EventItem,
  type EventKind,
  type HistoryFilter,
  type QuarantineItem,
  type Severity,
  type UiError,
} from "../api";
import ConfirmDialog from "../components/ConfirmDialog.vue";
import StateBlock from "../components/StateBlock.vue";

const emit = defineEmits<{ lost: [error: UiError]; changed: [] }>();

const tab = ref<"quarantine" | "history">("quarantine");

// ----- Quarantine -----

const items = ref<QuarantineItem[] | null>(null);
const loadError = ref<string | null>(null);
const selectedId = ref<number | null>(null);
const selected = computed(() => items.value?.find((item) => item.id === selectedId.value) ?? null);
const inQuarantine = computed(() => items.value?.filter((item) => item.status === "quarantined") ?? []);

const statusLabel: Record<QuarantineItem["status"], string> = {
  quarantined: "En cuarentena",
  restored: "Restaurado",
  deleted: "Eliminado",
  corrupt: "Irrecuperable",
};

/** A failed action is shown without losing the list or the selection. */
const actionError = ref<{ title: string; message: string } | null>(null);
const busy = ref(false);
const dialog = ref<"restore" | "delete" | null>(null);
const excludeHash = ref(false);
/** Asked for when the original place cannot be used (CU-03 A2). */
const otherPlace = ref<string | null>(null);

function handle(failure: UiError, title: string): boolean {
  if (isConnectionLost(failure)) {
    emit("lost", failure);
    return true;
  }
  // Declining the elevation is not an error: the action is just cancelled.
  if (failure.kind === "cancelled") return true;
  actionError.value = { title, message: failure.message };
  return false;
}

async function loadQuarantine() {
  loadError.value = null;
  try {
    items.value = await api.quarantine();
    if (selectedId.value !== null && !selected.value) selectedId.value = null;
  } catch (error) {
    const failure = asUiError(error);
    if (isConnectionLost(failure)) emit("lost", failure);
    else loadError.value = failure.message;
  }
}

function openRestore() {
  excludeHash.value = false;
  otherPlace.value = null;
  dialog.value = "restore";
}

async function restore() {
  const item = selected.value;
  if (!item) return;
  busy.value = true;
  try {
    await api.restoreQuarantined(item.id, excludeHash.value, otherPlace.value?.trim() || null);
    dialog.value = null;
    await loadQuarantine();
    emit("changed");
  } catch (error) {
    const failure = asUiError(error);
    if (failure.kind === "destination") {
      // Ask for another place and let the user try again.
      otherPlace.value = otherPlace.value ?? "";
      actionError.value = null;
    } else {
      dialog.value = null;
      handle(failure, `No se pudo restaurar ${fileName(item.original_path)}`);
      if (failure.kind === "corrupt") await loadQuarantine();
    }
  } finally {
    busy.value = false;
  }
}

async function remove() {
  const item = selected.value;
  if (!item) return;
  busy.value = true;
  try {
    await api.deleteQuarantined(item.id);
    dialog.value = null;
    await loadQuarantine();
    emit("changed");
  } catch (error) {
    dialog.value = null;
    handle(asUiError(error), `No se pudo eliminar ${fileName(item.original_path)}`);
  } finally {
    busy.value = false;
  }
}

function fileName(path: string): string {
  return path.split(/[\\/]/).pop() ?? path;
}

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Nothing else to do: the hash is on screen to copy by hand.
  }
}

// ----- History -----

const PAGE = 25;
type Period = "day" | "week" | "month" | "all";
const period = ref<Period>("week");
const kind = ref<EventKind | "">("");
const severity = ref<Severity | "">("");
const events = ref<EventItem[] | null>(null);
const total = ref(0);
/** The last id of every page before the current one. */
const pageStarts = ref<(number | null)[]>([null]);
const historyError = ref<string | null>(null);
const expanded = ref<number | null>(null);
const exportMessage = ref<string | null>(null);

const filter = computed<HistoryFilter>(() => {
  const days = { day: 1, week: 7, month: 30, all: 0 }[period.value];
  const from = days
    ? new Date(Date.now() - days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z")
    : null;
  return { from, kind: kind.value || null, severity: severity.value || null };
});

const pageNumber = computed(() => pageStarts.value.length);
const pageCount = computed(() => Math.max(1, Math.ceil(total.value / PAGE)));

async function loadHistory() {
  historyError.value = null;
  events.value = null;
  try {
    const before = pageStarts.value[pageStarts.value.length - 1];
    const page = await api.events(filter.value, before, PAGE);
    events.value = page.events;
    total.value = page.total;
  } catch (error) {
    const failure = asUiError(error);
    if (isConnectionLost(failure)) emit("lost", failure);
    else historyError.value = failure.message;
  }
}

function nextPage() {
  const last = events.value?.[events.value.length - 1];
  if (!last) return;
  pageStarts.value = [...pageStarts.value, last.id];
  void loadHistory();
}

function previousPage() {
  if (pageStarts.value.length <= 1) return;
  pageStarts.value = pageStarts.value.slice(0, -1);
  void loadHistory();
}

function clearFilters() {
  period.value = "all";
  kind.value = "";
  severity.value = "";
}

watch(filter, () => {
  pageStarts.value = [null];
  void loadHistory();
});

async function exportCsv() {
  exportMessage.value = null;
  try {
    const path = await api.exportEvents(filter.value);
    exportMessage.value = `Historial exportado a ${path}`;
  } catch (error) {
    const failure = asUiError(error);
    if (isConnectionLost(failure)) emit("lost", failure);
    else exportMessage.value = `No se pudo exportar: ${failure.message}`;
  }
}

const kindLabel: Record<EventKind, string> = {
  detection: "Detección",
  scan: "Escaneo",
  update: "Actualización",
  config: "Configuración",
  license: "Licencia",
  error: "Error",
};

/** A sentence for each event, in plain words (docs/03-ui.md). */
function describe(event: EventItem): string {
  const file = event.file_path ? fileName(event.file_path) : "";
  switch (event.action) {
    case "quarantined":
      return `${event.threat_name} en ${file}, en cuarentena`;
    case "none":
      return `${event.threat_name} en ${file}`;
    case "restored":
      return `${event.threat_name}: ${file} restaurado`;
    case "deleted":
      return `${event.threat_name}: eliminado de la cuarentena`;
    case "exclusion_added":
      return `Exclusión añadida: ${event.details ?? ""}`;
    case "exclusion_removed":
      return `Exclusión eliminada: ${event.details ?? ""}`;
    case "signatures_updated":
      return "Firmas actualizadas";
    case "signatures_stale":
      return "Las firmas están desactualizadas";
    case "update_rejected":
    case "update_failed":
      return "No se pudieron actualizar las firmas";
    case "request_denied":
      return "Operación rechazada: requería administrador";
    case "scan_done":
      return "Escaneo terminado";
    case "scan_cancelled":
      return "Escaneo cancelado";
    case "scan_failed":
      return "Escaneo interrumpido";
    default:
      return event.threat_name ?? event.action ?? kindLabel[event.kind];
  }
}

onMounted(() => {
  void loadQuarantine();
  void loadHistory();
});
</script>

<template>
  <section class="space-y-4">
    <div role="tablist" class="flex gap-2 border-b border-slate-200 dark:border-slate-800">
      <button
        type="button"
        role="tab"
        :aria-selected="tab === 'quarantine'"
        class="px-3 py-2 text-sm"
        :class="tab === 'quarantine' ? 'border-b-2 border-slate-900 font-semibold dark:border-slate-100' : ''"
        @click="tab = 'quarantine'"
      >
        Cuarentena ({{ inQuarantine.length }})
      </button>
      <button
        type="button"
        role="tab"
        :aria-selected="tab === 'history'"
        class="px-3 py-2 text-sm"
        :class="tab === 'history' ? 'border-b-2 border-slate-900 font-semibold dark:border-slate-100' : ''"
        @click="tab = 'history'"
      >
        Historial
      </button>
    </div>

    <div
      v-if="actionError"
      role="alert"
      class="flex items-start justify-between gap-4 rounded border border-amber-300 bg-amber-50 p-4 text-sm dark:border-amber-800 dark:bg-amber-950"
    >
      <div>
        <p class="font-semibold">{{ actionError.title }}</p>
        <p>{{ actionError.message }}</p>
      </div>
      <button type="button" class="underline" @click="actionError = null">Entendido</button>
    </div>

    <!-- Quarantine -->
    <template v-if="tab === 'quarantine'">
      <StateBlock v-if="loadError" state="error" :message="`No se pudo cargar la cuarentena: ${loadError}`" @retry="loadQuarantine" />
      <StateBlock v-else-if="items === null" state="loading" />
      <StateBlock
        v-else-if="items.length === 0"
        state="empty"
        message="No hay nada en cuarentena. Cuando OxideGuard detecte una amenaza, aparecerá aquí."
      />
      <template v-else>
        <p class="text-sm text-slate-600 dark:text-slate-400">
          Los archivos en cuarentena están aislados y no pueden ejecutarse.
        </p>
        <table class="w-full text-left text-sm">
          <thead class="text-slate-500 dark:text-slate-400">
            <tr>
              <th class="w-8 py-2"><span class="sr-only">Seleccionar</span></th>
              <th class="py-2 font-normal">Amenaza</th>
              <th class="py-2 font-normal">Archivo original</th>
              <th class="py-2 font-normal">Fecha</th>
              <th class="py-2 font-normal">Estado</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in items"
              :key="item.id"
              class="cursor-pointer border-t border-slate-200 dark:border-slate-800"
              :class="selectedId === item.id ? 'bg-slate-100 dark:bg-slate-800' : ''"
              @click="selectedId = item.id"
            >
              <td class="py-2">
                <input
                  type="radio"
                  name="quarantine-item"
                  :checked="selectedId === item.id"
                  :aria-label="`Seleccionar ${item.threat_name}`"
                  @change="selectedId = item.id"
                />
              </td>
              <td class="py-2 font-medium">{{ item.threat_name }}</td>
              <td class="max-w-xs truncate py-2" :title="item.original_path">{{ item.original_path }}</td>
              <td class="py-2">{{ formatTime(item.quarantined_at) }}</td>
              <td class="py-2">{{ statusLabel[item.status] }}</td>
            </tr>
          </tbody>
        </table>

        <div v-if="selected" class="space-y-3 rounded border border-slate-200 p-4 text-sm dark:border-slate-800">
          <div class="flex flex-wrap gap-3">
            <button
              type="button"
              class="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
              :disabled="busy || selected.status !== 'quarantined'"
              @click="dialog = 'delete'"
            >
              Eliminar definitivamente <span class="text-xs text-slate-500">(UAC)</span>
            </button>
            <button
              type="button"
              class="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
              :disabled="busy || selected.status !== 'quarantined'"
              @click="openRestore"
            >
              Restaurar <span class="text-xs text-slate-500">(UAC)</span>
            </button>
          </div>
          <dl class="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
            <dt class="text-slate-500 dark:text-slate-400">Amenaza</dt>
            <dd>{{ selected.threat_name }}</dd>
            <dt class="text-slate-500 dark:text-slate-400">Ruta</dt>
            <dd class="break-all">{{ selected.original_path }}</dd>
            <dt class="text-slate-500 dark:text-slate-400">Tamaño</dt>
            <dd>{{ formatSize(selected.file_size) }}</dd>
            <dt class="text-slate-500 dark:text-slate-400">SHA-256</dt>
            <dd class="flex items-center gap-2">
              <code class="truncate">{{ selected.sha256 }}</code>
              <button type="button" class="underline" @click="copy(selected.sha256)">Copiar</button>
            </dd>
            <dt class="text-slate-500 dark:text-slate-400">Estado</dt>
            <dd>{{ statusLabel[selected.status] }}</dd>
          </dl>
        </div>
      </template>
    </template>

    <!-- History -->
    <template v-else>
      <div class="flex flex-wrap items-end gap-3 text-sm">
        <label>
          <span class="block text-slate-600 dark:text-slate-400">Fecha</span>
          <select v-model="period" class="mt-1 rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700">
            <option value="day">Últimas 24 horas</option>
            <option value="week">Últimos 7 días</option>
            <option value="month">Últimos 30 días</option>
            <option value="all">Todo</option>
          </select>
        </label>
        <label>
          <span class="block text-slate-600 dark:text-slate-400">Tipo</span>
          <select v-model="kind" class="mt-1 rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700">
            <option value="">Todos</option>
            <option v-for="(label, id) in kindLabel" :key="id" :value="id">{{ label }}</option>
          </select>
        </label>
        <label>
          <span class="block text-slate-600 dark:text-slate-400">Gravedad</span>
          <select v-model="severity" class="mt-1 rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700">
            <option value="">Todas</option>
            <option value="high">Alta</option>
            <option value="warning">Aviso</option>
            <option value="info">Información</option>
          </select>
        </label>
        <button
          type="button"
          class="ml-auto rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          @click="exportCsv"
        >
          Exportar CSV
        </button>
      </div>
      <p v-if="exportMessage" role="status" class="text-sm">{{ exportMessage }}</p>

      <StateBlock v-if="historyError" state="error" :message="`No se pudo cargar el historial: ${historyError}`" @retry="loadHistory" />
      <StateBlock v-else-if="events === null" state="loading" />
      <div v-else-if="events.length === 0" class="space-y-2">
        <StateBlock state="empty" message="No hay eventos con estos filtros." />
        <button type="button" class="text-sm underline" @click="clearFilters">Quitar los filtros</button>
      </div>
      <template v-else>
        <ul class="divide-y divide-slate-200 text-sm dark:divide-slate-800">
          <li v-for="event in events" :key="event.id">
            <button
              type="button"
              class="flex w-full gap-3 py-2 text-left"
              :aria-expanded="expanded === event.id"
              @click="expanded = expanded === event.id ? null : event.id"
            >
              <span class="w-36 shrink-0 text-slate-500 dark:text-slate-400">{{ formatTime(event.occurred_at) }}</span>
              <span class="w-28 shrink-0">{{ kindLabel[event.kind] }}</span>
              <span class="min-w-0 flex-1 truncate">
                <span v-if="event.severity === 'high'" aria-label="gravedad alta">[!] </span>{{ describe(event) }}
              </span>
            </button>
            <dl
              v-if="expanded === event.id"
              class="mb-2 grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1 rounded bg-slate-50 p-3 dark:bg-slate-900"
            >
              <template v-if="event.file_path">
                <dt class="text-slate-500 dark:text-slate-400">Ruta</dt>
                <dd class="break-all">{{ event.file_path }}</dd>
              </template>
              <template v-if="event.action">
                <dt class="text-slate-500 dark:text-slate-400">Acción</dt>
                <dd>{{ event.action }}</dd>
              </template>
              <template v-if="event.sha256">
                <dt class="text-slate-500 dark:text-slate-400">SHA-256</dt>
                <dd class="break-all"><code>{{ event.sha256 }}</code></dd>
              </template>
              <template v-if="event.actor">
                <dt class="text-slate-500 dark:text-slate-400">Usuario</dt>
                <dd>{{ event.actor }}</dd>
              </template>
              <template v-if="event.details">
                <dt class="text-slate-500 dark:text-slate-400">Detalle</dt>
                <dd>{{ event.details }}</dd>
              </template>
              <!-- HU-57: rule licences such as DRL 1.1 require crediting the
                   author with every detection. -->
              <template v-if="event.rule_author || event.rule_reference">
                <dt class="text-slate-500 dark:text-slate-400">Regla</dt>
                <dd class="break-all">
                  {{ event.rule_author ?? "autor desconocido" }}
                  <template v-if="event.rule_reference"> · {{ event.rule_reference }}</template>
                </dd>
              </template>
            </dl>
          </li>
        </ul>
        <div class="flex items-center justify-end gap-4 text-sm">
          <button type="button" class="underline disabled:no-underline disabled:opacity-50" :disabled="pageNumber <= 1" @click="previousPage">
            &lt; Anterior
          </button>
          <span>{{ pageNumber }} de {{ pageCount }}</span>
          <button type="button" class="underline disabled:no-underline disabled:opacity-50" :disabled="pageNumber >= pageCount" @click="nextPage">
            Siguiente &gt;
          </button>
        </div>
      </template>
    </template>

    <ConfirmDialog
      v-if="dialog === 'restore' && selected"
      :title="`¿Restaurar ${fileName(selected.original_path)}?`"
      confirm-label="Restaurar de todos modos"
      danger
      :busy="busy"
      @cancel="dialog = null"
      @confirm="restore"
    >
      <p>
        Este archivo se detectó como <strong>{{ selected.threat_name }}</strong>. Si lo restauras
        podrá ejecutarse y dañar el equipo.
      </p>
      <label class="flex items-center gap-2">
        <input v-model="excludeHash" type="checkbox" />
        Añadir a exclusiones para que no vuelva a detectarse
      </label>
      <p v-if="!excludeHash" class="text-slate-600 dark:text-slate-400">
        Sin la exclusión, volverá a cuarentena en el próximo escaneo.
      </p>
      <label v-if="otherPlace !== null" class="block">
        <span class="block text-amber-700 dark:text-amber-400">
          La ubicación original no está disponible. Indica otra ruta completa para el archivo:
        </span>
        <input
          v-model="otherPlace"
          class="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700"
          placeholder="C:\Users\ana\Documentos\recuperado.exe"
        />
      </label>
    </ConfirmDialog>

    <ConfirmDialog
      v-if="dialog === 'delete' && selected"
      :title="`¿Eliminar ${fileName(selected.original_path)} definitivamente?`"
      confirm-label="Eliminar"
      danger
      :busy="busy"
      @cancel="dialog = null"
      @confirm="remove"
    >
      <p>El archivo se borrará de la cuarentena y no se podrá recuperar.</p>
    </ConfirmDialog>
  </section>
</template>
