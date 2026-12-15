import { screen, waitFor } from "@testing-library/react"
import { expect, it, vi } from "vitest"

import { signalToast } from "@/components/railwatch/signal-toast"

vi.mock("@/lib/railwatch", () => ({
  railwatchRootOptions: () => ({}),
  startRailwatch: vi.fn(),
}))
vi.mock("@/components/railwatch/signal-toast", () => ({ signalToast: vi.fn() }))

it("boots a mounted sign-in page and displays the redirect flash once", async () => {
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }))
  const page = {
    component: "sessions/new",
    url: "/monitor/sign_in",
    version: "test",
    props: { errors: {}, google_oauth: false },
    flash: { alert: "Please sign in again." },
  }
  window.history.replaceState({}, "", page.url)
  document.head.innerHTML = '<meta name="railwatch-mount" content="/monitor">'
  document.body.innerHTML = `
    <script data-page="app" type="application/json">${JSON.stringify(page)}</script>
    <div id="app"></div>`

  await import("./inertia")

  const login = await screen.findByRole("button", { name: "Log in" })
  expect(login.closest("form")).toHaveAttribute("action", page.url)
  await waitFor(() => expect(signalToast).toHaveBeenCalledTimes(1))
  expect(signalToast).toHaveBeenCalledWith("stop", page.flash.alert)
})
