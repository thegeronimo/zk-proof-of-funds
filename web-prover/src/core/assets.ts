// Bundler-specific asset loading (Vite `?url`). Kept out of the pure modules so
// Node tests do not import it.
import vkUrl from "../circuit/vk.bin?url";

export async function loadVkFromBundle(): Promise<Uint8Array> {
  const res = await fetch(vkUrl);
  if (!res.ok) throw new Error(`could not load the verification key: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}
