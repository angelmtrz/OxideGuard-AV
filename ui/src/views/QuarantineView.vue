<script setup lang="ts">
import { onMounted, ref } from "vue";
import {
  api,
  asUiError,
  formatTime,
  type EventItem,
  type QuarantineItem,
  type UiError,
} from "../api";
import StateBlock from "../components/StateBlock.vue";

const emit = defineEmits<{ lost: [error: UiError] }>();

const tab = ref<"quarantine" | "history">("quarantine");
const items = ref<QuarantineItem[] | null>(null);
const events = ref<EventItem[] | null>(null);
const total = ref(0);
const error = ref<string | null>(null);

const statusLabel: Record<QuarantineItem["status"], string> = {
  quarantined: "En cuarentena",
  restored: "Restaurado",
  deleted: "Eliminado",
  corrupt: "Irrecuperable",
};

const severityLabel: Record<EventItem["severity"], string> = {
  info: "Información",
  warning: "Aviso",
  high: "Alta",
};

async function load() {
  error.value = null;
  items.value = null;
  events.value = null;
  try {
    const [quarantine, page] = await Promise.all([api.quarantine(), api.events(100)]);
    items.value = quarantine;
    events.value = page.events;
    total.value = page.total;
  } catch (failure) {
    const ui = asUiError(failure);
    if (ui.kind === "no_service" || ui.kind === "wrong_server") emit("lost", ui);
    else error.value = ui.message;
  }
}

onMounted(load);
</script>

<template>
  <section class="space-y-4">
    <div role="tablist" class="flex gap-2 border-b border-slate-200 dark:border-slate-800">
      <button
        v-for="option in [
          { id: 'quarantine', label: 'Cuarentena' },
          { id: 'history', label: 'Historial' },
        ] as const"
        :key="option.id"
        type="button"
        role="tab"
        :aria-selected="tab === option.id"
        class="px-3 py-2 text-sm"
        :class="tab === option.id ? 'border-b-2 border-slate-900 font-semibold dark:border-slate-100' : ''"
        @click="tab = option.id"
      >
        {{ option.label }}
      </button>
    </div>

    <StateBlock v-if="error" state="error" :message="error" @retry="load" />
    <StateBlock v-else-if="items === null || events === null" state="loading" />

    <template v-else-if="tab === 'quarantine'">
      <StateBlock
        v-if="items.length === 0"
        state="empty"
        message="No hay ningún archivo en cuarentena."
      />
      <table v-else class="w-full text-left text-sm">
        <thead class="text-slate-500 dark:text-slate-400">
          <tr>
            <th class="py-2 font-normal">Amenaza</th>
            <th class="py-2 font-normal">Archivo</th>
            <th class="py-2 font-normal">Fecha</th>
            <th class="py-2 font-normal">Estado</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="item in items"
            :key="item.id"
            class="border-t border-slate-200 dark:border-slate-800"
          >
            <td class="py-2 font-medium">{{ item.threat_name }}</td>
            <td class="max-w-xs truncate py-2" :title="item.original_path">
              {{ item.original_path }}
            </td>
            <td class="py-2">{{ formatTime(item.quarantined_at) }}</td>
            <td class="py-2">{{ statusLabel[item.status] }}</td>
          </tr>
        </tbody>
      </table>
    </template>

    <template v-else>
      <StateBlock v-if="events.length === 0" state="empty" message="El historial está vacío." />
      <template v-else>
        <p class="text-sm text-slate-500 dark:text-slate-400">
          Mostrando {{ events.length }} de {{ total }} eventos, del más reciente al más antiguo.
        </p>
        <ul class="divide-y divide-slate-200 text-sm dark:divide-slate-800">
          <li v-for="event in events" :key="event.id" class="py-2">
            <div class="flex gap-3">
              <span class="w-36 shrink-0 text-slate-500 dark:text-slate-400">
                {{ formatTime(event.occurred_at) }}
              </span>
              <span class="w-24 shrink-0">{{ severityLabel[event.severity] }}</span>
              <span class="min-w-0">
                <span class="font-medium">{{ event.threat_name ?? event.action ?? event.kind }}</span>
                <span v-if="event.file_path" class="block truncate" :title="event.file_path">
                  {{ event.file_path }}
                </span>
                <span v-if="event.details" class="block text-slate-600 dark:text-slate-400">
                  {{ event.details }}
                </span>
                <!-- HU-57: rule licences such as DRL 1.1 require crediting
                     the author with every detection. -->
                <span
                  v-if="event.rule_author || event.rule_reference"
                  class="block text-xs text-slate-500 dark:text-slate-400"
                >
                  Regla de {{ event.rule_author ?? "autor desconocido" }}
                  <template v-if="event.rule_reference"> · {{ event.rule_reference }}</template>
                </span>
              </span>
            </div>
          </li>
        </ul>
      </template>
    </template>
  </section>
</template>
