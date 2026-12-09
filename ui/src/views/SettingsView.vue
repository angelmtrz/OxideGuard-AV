<script setup lang="ts">
import { onMounted, ref } from "vue";
import {
  api,
  asUiError,
  formatTime,
  type ExclusionItem,
  type ExclusionList,
  type ServiceStatus,
  type Settings,
  type UiError,
} from "../api";
import ElevatedButton from "../components/ElevatedButton.vue";
import StateBlock from "../components/StateBlock.vue";

defineProps<{ status: ServiceStatus | null }>();
const emit = defineEmits<{ lost: [error: UiError] }>();

const list = ref<ExclusionList | null>(null);
const loadError = ref<string | null>(null);
const actionMessage = ref<string | null>(null);
const busy = ref(false);

// HU-23: what is shown is what the service answered, reloaded after every
// change; the field being edited is the only local value.
const settings = ref<Settings | null>(null);
const settingsError = ref<string | null>(null);
const settingsMessage = ref<string | null>(null);
const editingUrl = ref<string | null>(null);
const checking = ref(false);

async function loadSettings() {
  settingsError.value = null;
  settings.value = null;
  try {
    settings.value = await api.settings();
  } catch (failure) {
    const ui = asUiError(failure);
    if (ui.kind === "no_service" || ui.kind === "wrong_server") emit("lost", ui);
    else settingsError.value = ui.message;
  }
}

async function saveUrl(url: string | null) {
  if (url !== null && !url.startsWith("https://")) {
    settingsMessage.value = "La dirección debe empezar por https://";
    return;
  }
  busy.value = true;
  settingsMessage.value = null;
  try {
    await api.setUpdateUrl(url);
    editingUrl.value = null;
    settingsMessage.value = url ? "Dirección guardada." : "Actualización automática desactivada.";
  } catch (failure) {
    const ui = asUiError(failure);
    settingsMessage.value =
      ui.kind === "cancelled"
        ? "Cancelado: no se concedió el permiso de administrador."
        : "No se guardó: la dirección no es válida o no se pudo escribir la configuración.";
  } finally {
    busy.value = false;
    await loadSettings();
  }
}

async function updateNow() {
  checking.value = true;
  settingsMessage.value = null;
  try {
    const result = await api.checkForUpdates();
    settingsMessage.value = {
      installed: `Firmas actualizadas a la versión ${result.version}.`,
      up_to_date: "Las firmas ya están al día.",
      not_configured: "No hay dirección de actualizaciones configurada.",
      failed: `La actualización falló: ${result.message ?? "motivo desconocido"}`,
    }[result.outcome];
  } catch (failure) {
    settingsMessage.value = asUiError(failure).message;
  } finally {
    checking.value = false;
  }
}

const kind = ref<ExclusionItem["kind"]>("path");
const value = ref("");
const note = ref("");

const kindLabel: Record<ExclusionItem["kind"], string> = {
  path: "Ruta",
  extension: "Extensión",
  process: "Proceso",
  hash: "Hash SHA-256",
};

async function load() {
  loadError.value = null;
  list.value = null;
  try {
    list.value = await api.exclusions();
  } catch (failure) {
    const ui = asUiError(failure);
    if (ui.kind === "no_service" || ui.kind === "wrong_server") emit("lost", ui);
    else loadError.value = ui.message;
  }
}

/** Runs an elevated change and reports how it went. */
async function elevated(action: () => Promise<void>, done: string) {
  busy.value = true;
  actionMessage.value = null;
  try {
    await action();
    actionMessage.value = done;
    await load();
  } catch (failure) {
    const ui = asUiError(failure);
    actionMessage.value =
      ui.kind === "cancelled" ? "Cancelado: no se concedió el permiso de administrador." : ui.message;
  } finally {
    busy.value = false;
  }
}

function add() {
  const text = value.value.trim();
  if (!text) return;
  void elevated(async () => {
    await api.addExclusion(kind.value, text, note.value.trim() || null);
    value.value = "";
    note.value = "";
  }, "Exclusión añadida.");
}

function remove(item: ExclusionItem) {
  void elevated(() => api.removeExclusion(item.id), "Exclusión eliminada.");
}

onMounted(() => Promise.all([load(), loadSettings()]));
</script>

<template>
  <div class="space-y-10">
    <section class="space-y-3">
      <h2 class="text-lg font-semibold">Protección</h2>
      <StateBlock v-if="status === null" state="loading" />
      <p v-else class="text-sm">
        Protección en tiempo real:
        <strong>{{ status.real_time_protection ? "activada" : "no disponible" }}</strong>
        <span v-if="!status.real_time_protection" class="block text-slate-600 dark:text-slate-400">
          Llegará con el controlador de archivos. Mientras tanto, OxideGuard analiza bajo demanda y
          Microsoft Defender sigue protegiendo el equipo.
        </span>
      </p>
    </section>

    <section class="space-y-3">
      <h2 class="text-lg font-semibold">Firmas</h2>
      <StateBlock v-if="settingsError" state="error" :message="settingsError" @retry="loadSettings" />
      <StateBlock v-else-if="settings === null" state="loading" />
      <template v-else>
        <p class="text-sm">
          Actualización automática:
          <strong>{{ settings.update_url ? "activada" : "desactivada" }}</strong>
          <span v-if="settings.update_url" class="block break-all text-slate-600 dark:text-slate-400">
            Desde {{ settings.update_url }}. Se comprueba cada 4 horas.
          </span>
          <span v-else class="block text-slate-600 dark:text-slate-400">
            Indica la dirección del índice de firmas para activarla.
          </span>
        </p>
        <form
          v-if="editingUrl !== null"
          class="flex flex-wrap items-end gap-3"
          @submit.prevent="saveUrl(editingUrl.trim())"
        >
          <label class="min-w-64 flex-1 text-sm">
            <span class="block text-slate-600 dark:text-slate-400">Dirección del índice</span>
            <input
              v-model="editingUrl"
              required
              type="url"
              class="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700"
              placeholder="https://firmas.ejemplo.com/latest"
            />
          </label>
          <ElevatedButton
            label="Guardar"
            :disabled="busy || !editingUrl.trim()"
            @click="saveUrl(editingUrl.trim())"
          />
          <button
            type="button"
            class="rounded px-3 py-1.5 text-sm hover:bg-slate-100 dark:hover:bg-slate-800"
            @click="editingUrl = null"
          >
            Cancelar
          </button>
        </form>
        <div v-else class="flex flex-wrap gap-3">
          <ElevatedButton
            :label="settings.update_url ? 'Cambiar dirección' : 'Activar'"
            :disabled="busy"
            @click="editingUrl = settings.update_url ?? ''"
          />
          <ElevatedButton
            v-if="settings.update_url"
            label="Desactivar"
            :disabled="busy"
            @click="saveUrl(null)"
          />
          <button
            type="button"
            class="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:hover:bg-slate-800"
            :disabled="checking || !settings.update_url"
            @click="updateNow"
          >
            {{ checking ? "Comprobando…" : "Actualizar ahora" }}
          </button>
        </div>
        <p v-if="settingsMessage" role="status" class="text-sm">{{ settingsMessage }}</p>
      </template>
    </section>

    <section class="space-y-6">
      <div>
        <h2 class="text-lg font-semibold">Exclusiones</h2>
        <p class="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Lo excluido no se analiza. Cada cambio requiere permiso de administrador y queda en el
          historial. Se rechazan las exclusiones demasiado amplias.
        </p>
      </div>

      <form class="flex flex-wrap items-end gap-3" @submit.prevent="add">
        <label class="text-sm">
          <span class="block text-slate-600 dark:text-slate-400">Tipo</span>
          <select
            v-model="kind"
            class="mt-1 rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700"
          >
            <option v-for="(label, id) in kindLabel" :key="id" :value="id">{{ label }}</option>
          </select>
        </label>
        <label class="min-w-64 flex-1 text-sm">
          <span class="block text-slate-600 dark:text-slate-400">Valor</span>
          <input
            v-model="value"
            required
            class="mt-1 w-full rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700"
            placeholder="C:\Proyectos\build"
          />
        </label>
        <label class="text-sm">
          <span class="block text-slate-600 dark:text-slate-400">Nota (opcional)</span>
          <input
            v-model="note"
            class="mt-1 rounded border border-slate-300 bg-transparent px-2 py-1.5 dark:border-slate-700"
          />
        </label>
        <ElevatedButton label="Añadir" :disabled="busy || !value.trim()" @click="add" />
      </form>
      <p v-if="actionMessage" role="status" class="text-sm">{{ actionMessage }}</p>

      <StateBlock v-if="loadError" state="error" :message="loadError" @retry="load" />
      <StateBlock v-else-if="list === null" state="loading" />
      <template v-else>
        <p v-if="list.rejected > 0" role="alert" class="text-sm text-amber-700 dark:text-amber-400">
          Hay {{ list.rejected }} exclusiones guardadas que no son válidas y se ignoran. Puede que
          otro programa haya modificado los datos de OxideGuard.
        </p>
        <StateBlock v-if="list.items.length === 0" state="empty" message="No hay exclusiones." />
        <table v-else class="w-full text-left text-sm">
          <thead class="text-slate-500 dark:text-slate-400">
            <tr>
              <th class="py-2 font-normal">Tipo</th>
              <th class="py-2 font-normal">Valor</th>
              <th class="py-2 font-normal">Añadida</th>
              <th class="py-2 font-normal"><span class="sr-only">Acciones</span></th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in list.items"
              :key="item.id"
              class="border-t border-slate-200 dark:border-slate-800"
            >
              <td class="py-2">{{ kindLabel[item.kind] }}</td>
              <td class="py-2">
                <span class="font-medium">{{ item.value }}</span>
                <span v-if="item.note" class="block text-slate-500 dark:text-slate-400">
                  {{ item.note }}
                </span>
              </td>
              <td class="py-2">{{ formatTime(item.created_at) }}</td>
              <td class="py-2 text-right">
                <ElevatedButton label="Quitar" :disabled="busy" @click="remove(item)" />
              </td>
            </tr>
          </tbody>
        </table>
      </template>
    </section>

    <section class="space-y-2">
      <h2 class="text-lg font-semibold">Licencia</h2>
      <p class="text-sm">
        Edición <strong>Free</strong>. Las funciones Pro (anti-ransomware, protección USB) llegarán
        en una versión posterior.
      </p>
    </section>
  </div>
</template>
