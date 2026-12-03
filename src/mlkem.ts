/**
 * ML-KEM post-quantum key encapsulation (FIPS 203), compiled to WebAssembly from the RustCrypto `ml-kem` crate.
 *
 * All three parameter sets are available: ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Secret keys are the 64 byte seed of
 * FIPS 203 key generation. Every encapsulation uses fresh randomness from the platform's cryptographic random
 * generator. Secret keys and randomness are wiped from WebAssembly memory after every call.
 *
 * @example
 * ```ts
 * import MlKem from "@rabbit-company/ml-kem";
 *
 * const recipient = await MlKem.ML_KEM_768.generateKeyPair();
 * const { ciphertext, sharedSecret } = await MlKem.ML_KEM_768.encapsulate(recipient.publicKey);
 * const received = await MlKem.ML_KEM_768.decapsulate(ciphertext, recipient.secretKey);
 * ```
 *
 * @module
 */
import init, { mlkem_decapsulate, mlkem_encapsulate, mlkem_public_key } from "./mlkem_wasm.js";
import wasm from "./mlkem_wasm_base64.ts";

/** ML-KEM key generation, encapsulation and decapsulation. */
export namespace MlKem {
	/** Secret key (seed) length in bytes, the same for every parameter set. */
	export const SECRET_KEY_LENGTH = 64;
	/** Shared secret length in bytes, the same for every parameter set. */
	export const SHARED_SECRET_LENGTH = 32;

	/** A secret key and the public key that belongs to it. */
	export interface KeyPair {
		/** The public (encapsulation) key to share. */
		publicKey: Uint8Array;
		/** The 64 byte secret key (seed) to keep private. */
		secretKey: Uint8Array;
	}

	/** The result of {@link ParameterSet.encapsulate}. */
	export interface Encapsulation {
		/** The ciphertext to send to the owner of the public key. */
		ciphertext: Uint8Array;
		/** The 32 byte shared secret. Keep it private and wipe it when done. */
		sharedSecret: Uint8Array;
	}

	/** One ML-KEM parameter set. */
	export interface ParameterSet {
		/** The parameter set's name, such as `ML-KEM-768`. */
		readonly name: string;
		/** Public key length in bytes. */
		readonly PUBLIC_KEY_LENGTH: number;
		/** Ciphertext length in bytes. */
		readonly CIPHERTEXT_LENGTH: number;

		/**
		 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
		 *
		 * @returns {Promise<KeyPair>} The new key pair.
		 *
		 * @example
		 * ```ts
		 * const { publicKey, secretKey } = await MlKem.ML_KEM_768.generateKeyPair();
		 * ```
		 */
		generateKeyPair(): Promise<KeyPair>;

		/**
		 * Computes the public key of a secret key.
		 *
		 * @param {Uint8Array} secretKey - A 64 byte secret key.
		 * @returns {Promise<Uint8Array>} The public key. Rejects with `secret key must be 64 bytes` for other lengths.
		 *
		 * @example
		 * ```ts
		 * const { secretKey } = await MlKem.ML_KEM_768.generateKeyPair();
		 * const publicKey = await MlKem.ML_KEM_768.publicKey(secretKey);
		 * ```
		 */
		publicKey(secretKey: Uint8Array): Promise<Uint8Array>;

		/**
		 * Creates a fresh shared secret for the owner of a public key, and the ciphertext that carries it.
		 *
		 * @param {Uint8Array} publicKey - The recipient's public key.
		 * @returns {Promise<Encapsulation>} The ciphertext and the shared secret. Rejects with `public key must be … bytes` or
		 * `public key is invalid` when the key fails the FIPS 203 check.
		 *
		 * @example
		 * ```ts
		 * const recipient = await MlKem.ML_KEM_768.generateKeyPair();
		 * const { ciphertext, sharedSecret } = await MlKem.ML_KEM_768.encapsulate(recipient.publicKey);
		 * ```
		 */
		encapsulate(publicKey: Uint8Array): Promise<Encapsulation>;

		/**
		 * Recovers the shared secret from a ciphertext. A changed ciphertext does not make this fail: like FIPS 203
		 * requires, it gives an unrelated secret instead (implicit rejection). Use the shared secret as the key of an
		 * authenticated cipher so tampering is detected there.
		 *
		 * @param {Uint8Array} ciphertext - The ciphertext from {@link encapsulate}.
		 * @param {Uint8Array} secretKey - The 64 byte secret key.
		 * @returns {Promise<Uint8Array>} The 32 byte shared secret. Rejects with `ciphertext must be … bytes` or `secret key must be 64 bytes`.
		 *
		 * @example
		 * ```ts
		 * const recipient = await MlKem.ML_KEM_768.generateKeyPair();
		 * const { ciphertext, sharedSecret } = await MlKem.ML_KEM_768.encapsulate(recipient.publicKey);
		 * const received = await MlKem.ML_KEM_768.decapsulate(ciphertext, recipient.secretKey); // equal to sharedSecret
		 * ```
		 */
		decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
	}

	let loading: Promise<unknown> | null = null;

	function load(): Promise<unknown> {
		loading ??= init({ module_or_path: fromBase64(wasm) }).catch((error) => {
			loading = null;
			throw error;
		});
		return loading;
	}

	function failure(error: unknown): Error {
		return new Error(typeof error === "string" ? error : "key encapsulation failed");
	}

	function fromBase64(text: string): Uint8Array {
		return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
	}

	function parameterSet(level: 512 | 768 | 1024, publicKeyLength: number, ciphertextLength: number): ParameterSet {
		async function publicKey(secretKey: Uint8Array): Promise<Uint8Array> {
			await load();
			try {
				return mlkem_public_key(level, secretKey);
			} catch (error) {
				throw failure(error);
			}
		}

		return Object.freeze({
			name: `ML-KEM-${level}`,
			PUBLIC_KEY_LENGTH: publicKeyLength,
			CIPHERTEXT_LENGTH: ciphertextLength,

			async generateKeyPair(): Promise<KeyPair> {
				const secretKey = crypto.getRandomValues(new Uint8Array(SECRET_KEY_LENGTH));
				return { publicKey: await publicKey(secretKey), secretKey };
			},

			publicKey,

			async encapsulate(publicKey: Uint8Array): Promise<Encapsulation> {
				await load();
				const randomness = crypto.getRandomValues(new Uint8Array(32));
				let combined: Uint8Array;
				try {
					combined = mlkem_encapsulate(level, publicKey, randomness);
				} catch (error) {
					throw failure(error);
				} finally {
					randomness.fill(0);
				}
				const result = { ciphertext: combined.slice(0, ciphertextLength), sharedSecret: combined.slice(ciphertextLength) };
				combined.fill(0);
				return result;
			},

			async decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
				await load();
				try {
					return mlkem_decapsulate(level, secretKey, ciphertext);
				} catch (error) {
					throw failure(error);
				}
			},
		});
	}

	/** ML-KEM-512: NIST security category 1. 800 byte public keys and 768 byte ciphertexts. */
	export const ML_KEM_512: ParameterSet = parameterSet(512, 800, 768);
	/** ML-KEM-768: NIST security category 3. 1,184 byte public keys and 1,088 byte ciphertexts. */
	export const ML_KEM_768: ParameterSet = parameterSet(768, 1184, 1088);
	/** ML-KEM-1024: NIST security category 5, the level CNSA 2.0 requires. 1,568 byte public keys and ciphertexts. */
	export const ML_KEM_1024: ParameterSet = parameterSet(1024, 1568, 1568);
}

export default MlKem;
