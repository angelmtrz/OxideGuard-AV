<script setup lang="ts">
import { onMounted, ref } from "vue";
import { api, asUiError, type ServiceStatus, type UiError } from "./api";
import HomeView from "./views/HomeView.vue";
import QuarantineView from "./views/QuarantineView.vue";
import SettingsView from "./views/SettingsView.vue";
import NoService from "./components/NoService.vue";

type Destination = "home" | "quarantine" | "settings";

const destinations: { id: Destination; label: string }[] = [
  { id: "home", label: "Inicio" },
  { id: "quarantine", label: "Cuarentena" },
  { id: "settings", label: "Configuración" },
];

const current = ref<Destination>("home");
const status = ref<ServiceStatus | null>(null);
/** Set when the service cannot be reached: every view shows it instead. */
const connection = ref<UiError | null>(null);
const loading = ref(true);

async function refresh() {
  loading.value = true;
  try {
    status.value = await api.status();
    connection.value = null;
  } catch (error) {
    const failure = asUiError(error);
    if (failure.kind === "no_service" || failure.kind === "wrong_server") {
      connection.value = failure;
      status.value = null;
    } else {
      throw error;
    }
  } finally {
    loading.value = false;
  }
}

/** A view lost the service: show the shared "no service" state. */
function lost(failure: UiError) {
  connection.value = failure;
}

onMounted(refresh);
</script>

<template>
  <div class="flex h-screen min-h-[560px] min-w-[800px] flex-col">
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
          :class="
            current === destination.id
              ? 'bg-slate-100 font-semibold dark:bg-slate-800'
              : ''
          "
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
        <NoService v-if="connection" :error="connection" @retry="refresh" />
        <HomeView
          v-else-if="current === 'home'"
          :status="status"
          :loading="loading"
          @refresh="refresh"
          @lost="lost"
          @open-history="current = 'quarantine'"
        />
        <QuarantineView v-else-if="current === 'quarantine'" @lost="lost" />
        <SettingsView v-else @lost="lost" />
      </main>
    </div>
  </div>
</template>
