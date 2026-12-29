/**
 * Browser entry point loaded by Vite's index.html. Mount the single React application.
 */
import React from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { SessionGate } from "./SessionGate";
import { PlatformAdminShortcut } from "./PlatformAdminShortcut";
import { TenantAdminShortcut } from "./TenantAdminShortcut";
import { ComposeMessageAction } from "./ComposeMessageAction";
import { ApiAccessAction } from "./ApiAccessAction";
import { ProviderSimulationAction } from "./ProviderSimulationAction";
import "./style.css";
import "./compose-message.css";
import "./api-access.css";
import "./profile.css";
import "./mailbox-ux.css";
import "./mailbox-workflow.css";
import "./account-drawer.css";
import "./pwa";
import { restoreTheme } from "./theme";
import { installClipboardFallback } from "./clipboard";
// Apply compatibility and saved presentation state before mounting screens.
installClipboardFallback();
restoreTheme();
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <SessionGate>
      <App />
      <PlatformAdminShortcut />
      <TenantAdminShortcut />
      <ComposeMessageAction />
      <ApiAccessAction />
      <ProviderSimulationAction />
    </SessionGate>
  </React.StrictMode>,
);
