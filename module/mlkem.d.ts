/** ML-KEM key generation, encapsulation and decapsulation. */
export declare namespace MlKem {
	/** Secret key (seed) length in bytes, the same for every parameter set. */
	const SECRET_KEY_LENGTH = 64;
	/** Shared secret length in bytes, the same for every parameter set. */
	const SHARED_SECRET_LENGTH = 32;
	/** A secret key and the public key that belongs to it. */
	interface KeyPair {
		/** The public (encapsulation) key to share. */
		publicKey: Uint8Array;
		/** The 64 byte secret key (seed) to keep private. */
		secretKey: Uint8Array;
	}
	/** The result of {@link ParameterSet.encapsulate}. */
	interface Encapsulation {
		/** The ciphertext to send to the owner of the public key. */
		ciphertext: Uint8Array;
		/** The 32 byte shared secret. Keep it private and wipe it when done. */
		sharedSecret: Uint8Array;
	}
	/** One ML-KEM parameter set. */
	interface ParameterSet {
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
	/** ML-KEM-512: NIST security category 1. 800 byte public keys and 768 byte ciphertexts. */
	const ML_KEM_512: ParameterSet;
	/** ML-KEM-768: NIST security category 3. 1,184 byte public keys and 1,088 byte ciphertexts. */
	const ML_KEM_768: ParameterSet;
	/** ML-KEM-1024: NIST security category 5, the level CNSA 2.0 requires. 1,568 byte public keys and ciphertexts. */
	const ML_KEM_1024: ParameterSet;
}

export {
	MlKem as default,
};

export {};
