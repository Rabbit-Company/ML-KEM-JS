import { describe, expect, spyOn, test } from "bun:test";

import MlKem from "../src/mlkem.ts";
import vectors from "./test-vectors.json";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
const sets = { 512: MlKem.ML_KEM_512, 768: MlKem.ML_KEM_768, 1024: MlKem.ML_KEM_1024 } as const;
const set = (level: number) => sets[level as keyof typeof sets];

describe("ML-KEM", () => {
	test.each(vectors.keyGen)("matches NIST key generation test $tcId", async (vector) => {
		expect(toHex(await set(vector.level).publicKey(hex(vector.seed)))).toBe(vector.ek);
	});

	test.each(vectors.encapsulation)("matches NIST encapsulation test $tcId", async (vector) => {
		const randomness = spyOn(crypto, "getRandomValues").mockImplementationOnce(((array: Uint8Array) => {
			array.set(hex(vector.m));
			return array;
		}) as typeof crypto.getRandomValues);
		try {
			const { ciphertext, sharedSecret } = await set(vector.level).encapsulate(hex(vector.ek));
			expect(toHex(ciphertext)).toBe(vector.c);
			expect(toHex(sharedSecret)).toBe(vector.k);
		} finally {
			randomness.mockRestore();
		}
	});

	test.each(vectors.encapsulationKeyCheck)("matches NIST encapsulation key check $tcId ($reason)", async (vector) => {
		const result = set(vector.level).encapsulate(hex(vector.ek));
		if (vector.valid) expect((await result).sharedSecret).toHaveLength(32);
		else await expect(result).rejects.toThrow("public key is invalid");
	});

	test.each(Object.values(sets))("%o gives both sides the same secret and never repeats", async (parameters) => {
		const recipient = await parameters.generateKeyPair();
		expect(recipient.secretKey).toHaveLength(64);
		expect(recipient.publicKey).toHaveLength(parameters.PUBLIC_KEY_LENGTH);

		const first = await parameters.encapsulate(recipient.publicKey);
		const second = await parameters.encapsulate(recipient.publicKey);
		expect(first.ciphertext).toHaveLength(parameters.CIPHERTEXT_LENGTH);
		expect(first.sharedSecret).toHaveLength(32);
		expect(toHex(first.sharedSecret)).not.toBe(toHex(second.sharedSecret));
		expect(toHex(first.ciphertext)).not.toBe(toHex(second.ciphertext));

		expect(await parameters.decapsulate(first.ciphertext, recipient.secretKey)).toEqual(first.sharedSecret);
		expect(await parameters.decapsulate(second.ciphertext, recipient.secretKey)).toEqual(second.sharedSecret);
	});

	test("another secret key or a changed ciphertext gives an unrelated secret", async () => {
		const recipient = await MlKem.ML_KEM_1024.generateKeyPair();
		const other = await MlKem.ML_KEM_1024.generateKeyPair();
		const { ciphertext, sharedSecret } = await MlKem.ML_KEM_1024.encapsulate(recipient.publicKey);

		expect(await MlKem.ML_KEM_1024.decapsulate(ciphertext, other.secretKey)).not.toEqual(sharedSecret);
		for (const index of [0, 700, 1567]) {
			const changed = ciphertext.slice();
			changed[index]! ^= 1;
			expect(await MlKem.ML_KEM_1024.decapsulate(changed, recipient.secretKey)).not.toEqual(sharedSecret);
		}
	});

	test("refuses wrong lengths and keys from another parameter set", async () => {
		const recipient = await MlKem.ML_KEM_768.generateKeyPair();
		const { ciphertext } = await MlKem.ML_KEM_768.encapsulate(recipient.publicKey);

		await expect(MlKem.ML_KEM_768.publicKey(new Uint8Array(32))).rejects.toThrow("secret key must be 64 bytes");
		await expect(MlKem.ML_KEM_768.encapsulate(recipient.publicKey.slice(1))).rejects.toThrow("public key must be 1184 bytes");
		await expect(MlKem.ML_KEM_1024.encapsulate(recipient.publicKey)).rejects.toThrow("public key must be 1568 bytes");
		await expect(MlKem.ML_KEM_768.decapsulate(ciphertext.slice(1), recipient.secretKey)).rejects.toThrow("ciphertext must be 1088 bytes");
		await expect(MlKem.ML_KEM_768.decapsulate(ciphertext, new Uint8Array(65))).rejects.toThrow("secret key must be 64 bytes");
	});

	test("leaves the caller's secret key unchanged", async () => {
		const recipient = await MlKem.ML_KEM_768.generateKeyPair();
		const copy = recipient.secretKey.slice();
		const { ciphertext } = await MlKem.ML_KEM_768.encapsulate(recipient.publicKey);
		await MlKem.ML_KEM_768.decapsulate(ciphertext, recipient.secretKey);
		await MlKem.ML_KEM_768.publicKey(recipient.secretKey);

		expect(recipient.secretKey).toEqual(copy);
	});
});
