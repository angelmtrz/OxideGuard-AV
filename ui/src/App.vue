<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import {
  api,
  asUiError,
  isConnectionLost,
  isScanActive,
  type ServiceStatus,
  type UiError,
} from "./api";
import HomeView from "./views/HomeView.vue";
import QuarantineView from "./views/QuarantineView.vue";
import SettingsView from "./views/SettingsView.vue";
import NoService from "./components/NoService.vue";

type Destination = "home" | "quarantine" | "settings";

const current = ref<Destination>("home");
const status = ref<ServiceStatus | null>(null);
/** Set when the service cannot be reached: every view shows it instead. */
const connection = ref<UiError | null>(null);
const loading = ref(true);

const destinations = computed<{ id: Destination; label: string }[]>(() => [
  { id: "home", label: "Inicio" },
  {
    id: "quarantine",
    label: status.value?.quarantined_items
      ? `Cuarentena (${status.value.quarantined_items})`
      : "Cuarentena",
  },
  { id: "settings", label: "Configuración" },
]);

async function refresh() {
  try {
    status.value = await api.status();
    connection.value = null;
  } catch (error) {
    const failure = asUiError(error);
    if (isConnectionLost(failure)) {
      connection.value = failure;
      status.value = null;
    }
  } finally {
    loading.value = false;
  }
}

/** A view lost the service: show the shared "no service" state. */
function lost(failure: UiError) {
  connection.value = failure;
}

// The window follows a scan closely while it runs, and otherwise checks now
// and then. Closing the window stops all of this; the service goes on.
let timer: number | undefined;
function schedule() {
  const delay = isScanActive(status.value?.scan) ? 1000 : 10000;
  timer = window.setTimeout(async () => {
    await refresh();
    schedule();
  }, delay);
}

onMounted(async () => {
  current.value = await api.launchView().catch(() => "home" as const);
  await refresh();
  schedule();
});
onUnmounted(() => window.clearTimeout(timer));

function refreshSoon() {
  window.clearTimeout(timer);
  void refresh().then(schedule);
}
</script>

<template>
  <div class="flex h-screen min-h-140 min-w-200 flex-col">
    <header
      class="flex items-center justify-between border-b border-slate-200 px-5 py-3 dark:border-slate-800"
    >
      <h1 class="text-base font-semibold">OxideGuard AV</h1>
      <span class="text-sm text-slate-500 dark:text-slate-400">Edición Free</span>
    </header>

    <div class="flex min-h-0 flex-1">
      <nav
        aria-label="Secciones"
        class="flex w-48 shrink-0 flex-col border-r border-slate-200 p-2 dark:border-slate-800"
      >
        <button
          v-for="destination in destinations"
          :key="destination.id"
          type="button"
          class="rounded px-3 py-2 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-800"
          :class="current === destination.id ? 'bg-slate-100 font-semibold dark:bg-slate-800' : ''"
          :aria-current="current === destination.id ? 'page' : undefined"
          @click="current = destination.id"
        >
          {{ destination.label }}
        </button>
        <span class="mt-auto px-3 py-2 text-xs text-slate-500 dark:text-slate-400">
          v{{ status?.service_version ?? "0.1.0" }}
        </span>
      </nav>

      <main class="min-w-0 flex-1 overflow-auto p-6">
        <NoService v-if="connection" :error="connection" @retry="refreshSoon" />
        <HomeView
          v-else-if="current === 'home'"
          :status="status"
          :loading="loading"
          @refresh="refreshSoon"
          @lost="lost"
          @open-quarantine="current = 'quarantine'"
        />
        <QuarantineView v-else-if="current === 'quarantine'" @lost="lost" @changed="refreshSoon" />
        <SettingsView v-else :status="status" @lost="lost" />
      </main>
    </div>
  </div>
</template>
