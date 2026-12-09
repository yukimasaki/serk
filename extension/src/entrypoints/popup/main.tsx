import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "../../ui/App";
import { chromeBridge } from "../../ui/bridge";
import "../../ui/style.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App bridge={chromeBridge} />
  </StrictMode>,
);
