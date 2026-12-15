import { createInertiaApp } from "@inertiajs/react"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"

import { initializeTheme } from "@/hooks/use-appearance"
import PersistentLayout from "@/layouts/persistent-layout"
import { applyMount } from "@/lib/mount"
import { loadPage } from "@/lib/pages"
import { railwatchRootOptions, startRailwatch } from "@/lib/railwatch"

// Served under a base path (RAILWATCH_BASE_PATH), every route helper must
// carry it; the server emits it the way the gem's embedded engine does.
applyMount()

const appName = import.meta.env.VITE_APP_NAME ?? "Railwatch"

void createInertiaApp({
  title: (title) => (title ? `${title} - ${appName}` : appName),

  resolve: async (name) => (await loadPage(name)).default,
  layout: () => PersistentLayout,

  setup({ el, App, props }) {
    createRoot(el, railwatchRootOptions()).render(
      <StrictMode>
        <App {...props} />
      </StrictMode>,
    )
  },

  defaults: {
    form: {
      forceIndicesArrayFormatInFormData: false,
      withAllErrors: true,
    },
  },

  progress: {
    color: "#4B5563",
  },
})

// This will set light / dark mode on load...
initializeTheme()

// Report Inertia visit timings to Railwatch (the platform monitors itself).
startRailwatch()
