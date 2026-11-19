// @aztec/bb.js's browser build does `import { Buffer } from "buffer"`, but only
// its UltraHonkBackend / AztecClientBackend classes use it, and this prover
// calls the Barretenberg API directly. The `buffer` npm package is not a
// dependency, so vite.config.ts aliases "buffer" to this file; it only has to
// make the import resolve, and behaves like Buffer.from for the byte inputs bb.js passes.
export const Buffer = {
  from(data: ArrayLike<number> | ArrayBufferLike): Uint8Array {
    return data instanceof Uint8Array ? data.slice() : new Uint8Array(data as ArrayBufferLike);
  },
};
