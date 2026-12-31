import "../../../packages/ui/src/styles.css";
import "./app.css";
import { StrictMode, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { OidcAuthProvider } from "./auth/OidcAuthProvider";
import { createUserManager } from "./auth/oidc";
import { config } from "./config";
import { ThemeProvider } from "./theme/theme";

async function bootstrap(): Promise<void> {
  let tree: ReactNode;
  // `import.meta.env.DEV` is a compile-time constant: this branch (MSW, mock auth) is removed from
  // production bundles, and `vite build` refuses to run with VITE_AXIOM_MOCKS enabled.
  if (import.meta.env.DEV && config.mocks) {
    const [{ startMocks }, { MockAuthProvider }] = await Promise.all([import("./mocks/browser"), import("./auth/MockAuthProvider")]);
    await startMocks(config.apiBase);
    tree = (
      <MockAuthProvider>
        <App />
      </MockAuthProvider>
    );
  } else {
    const manager = createUserManager(config.oidcAuthority, config.oidcClientId);
    tree = (
      <OidcAuthProvider manager={manager}>
        <App />
      </OidcAuthProvider>
    );
  }
  const el = document.getElementById("root");
  if (!el) throw new Error("#root missing");
  createRoot(el).render(
    <StrictMode>
      <ThemeProvider>{tree}</ThemeProvider>
    </StrictMode>,
  );
}

void bootstrap();
