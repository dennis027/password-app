/** Copy with automatic clearing. Browsers only allow clipboard writes while the page has focus,
 * so clearing is best-effort; the UI says so. */
let timer: number | undefined;
export async function secureCopy(value: string, clearAfterSeconds = 30): Promise<void> {
  await navigator.clipboard.writeText(value);
  window.clearTimeout(timer);
  timer = window.setTimeout(async () => {
    try { if ((await navigator.clipboard.readText().catch(() => value)) === value) await navigator.clipboard.writeText(""); } catch { /* not focused */ }
  }, clearAfterSeconds * 1000);
}
