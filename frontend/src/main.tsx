import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/outfit"; // KodiDesk typeface, self-hosted (CSP: font-src 'self')
import "./index.css";
import App from "./App";
import { applyTheme } from "./lib/theme";

applyTheme();
createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
