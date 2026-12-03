/* tslint:disable */
/* eslint-disable */

export function mlkem_decapsulate(level: number, secret: Uint8Array | number[], ciphertext: Uint8Array | number[]): Uint8Array;

/**
 * Returns the ciphertext followed by the 32 byte shared secret.
 */
export function mlkem_encapsulate(level: number, _public: Uint8Array | number[], randomness: Uint8Array | number[]): Uint8Array;

export function mlkem_public_key(level: number, secret: Uint8Array | number[]): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
	readonly memory: WebAssembly.Memory;
	readonly mlkem_decapsulate: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
	readonly mlkem_encapsulate: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
	readonly mlkem_public_key: (a: number, b: number, c: number) => [number, number, number, number];
	readonly __wbindgen_externrefs: WebAssembly.Table;
	readonly __wbindgen_malloc: (a: number, b: number) => number;
	readonly __wbindgen_free: (a: number, b: number, c: number) => void;
	readonly __externref_table_dealloc: (a: number) => void;
	readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init(module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
