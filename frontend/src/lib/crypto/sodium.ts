import _sodium from "libsodium-wrappers-sumo";

let ready = false;
export async function initSodium(): Promise<void> {
  await _sodium.ready;
  ready = true;
}
export function sodium(): typeof _sodium {
  if (!ready) throw new Error("libsodium not initialised; call initSodium() first");
  return _sodium;
}
