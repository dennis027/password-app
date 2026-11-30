export type Theme = "system" | "dark" | "light";
export function getTheme(): Theme { try { return (localStorage.getItem("dp.theme") as Theme) || "system"; } catch { return "system"; } }
export function applyTheme(t: Theme = getTheme()) {
  try { localStorage.setItem("dp.theme", t); } catch { /* ignore */ }
  if (t === "system") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
}
