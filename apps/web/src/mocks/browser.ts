import { setupWorker } from "msw/browser";
import { handlers } from "./handlers";

/** Starts the MSW service worker. Imported dynamically only when import.meta.env.DEV && VITE_AXIOM_MOCKS=1. */
export async function startMocks(apiBase: string): Promise<void> {
  const worker = setupWorker(...handlers(apiBase));
  await worker.start({ onUnhandledRequest: "bypass", quiet: false });
}
