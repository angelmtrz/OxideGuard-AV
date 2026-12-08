<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, asUiError, formatTime, type ExclusionItem, type ExclusionList, type UiError } from "../api";
import ElevatedButton from "../components/ElevatedButton.vue";
import StateBlock from "../components/StateBlock.vue";

const emit = defineEmits<{ lost: [error: UiError] }>();

const list = ref<ExclusionList | null>(null);
const loadError = ref<string | null>(null);
const actionMessage = ref<string | null>(null);
const busy = ref(false);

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

onMounted(load);
</script>

<template>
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
</template>
