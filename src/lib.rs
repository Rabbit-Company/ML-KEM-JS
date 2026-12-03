use ml_kem::{B32, Decapsulate, KeyExport, Seed, TryKeyInit};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_KEY_LENGTH: usize = 64;
pub const RANDOMNESS_LENGTH: usize = 32;
pub const SHARED_SECRET_LENGTH: usize = 32;

/// The three ML-KEM parameter sets of FIPS 203.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl Level {
    pub fn from_number(level: u32) -> Result<Self, String> {
        match level {
            512 => Ok(Self::MlKem512),
            768 => Ok(Self::MlKem768),
            1024 => Ok(Self::MlKem1024),
            _ => Err("level must be 512, 768 or 1024".to_string()),
        }
    }

    pub fn public_key_length(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    pub fn ciphertext_length(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }
}

/// The 64 byte FIPS 203 key generation seed: d followed by z.
fn seed(secret: &[u8]) -> Result<Zeroizing<Seed>, String> {
    Seed::try_from(secret)
        .map(Zeroizing::new)
        .map_err(|_| format!("secret key must be {SECRET_KEY_LENGTH} bytes"))
}

macro_rules! operations {
    ($local:ident, $module:ident) => {
        mod $local {
            use super::*;
            use ml_kem::$module::{Ciphertext, DecapsulationKey, EncapsulationKey};

            pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, String> {
                let key = DecapsulationKey::from_seed((*seed(secret)?).clone());
                Ok(key.encapsulation_key().to_bytes().to_vec())
            }

            pub fn encapsulate(
                public: &[u8],
                randomness: &[u8],
            ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
                let key = EncapsulationKey::new_from_slice(public)
                    .map_err(|_| "public key is invalid".to_string())?;
                let randomness = Zeroizing::new(
                    B32::try_from(randomness)
                        .map_err(|_| format!("randomness must be {RANDOMNESS_LENGTH} bytes"))?,
                );

                let (ciphertext, shared) = key.encapsulate_deterministic(&randomness);
                Ok((ciphertext.to_vec(), Zeroizing::new(shared.to_vec())))
            }

            pub fn decapsulate(
                secret: &[u8],
                ciphertext: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, String> {
                let key = DecapsulationKey::from_seed((*seed(secret)?).clone());
                let ciphertext = Ciphertext::try_from(ciphertext)
                    .map_err(|_| "ciphertext has the wrong length".to_string())?;

                Ok(Zeroizing::new(key.decapsulate(&ciphertext).to_vec()))
            }
        }
    };
}

operations!(kem512, ml_kem_512);
operations!(kem768, ml_kem_768);
operations!(kem1024, ml_kem_1024);

pub fn public_key(level: Level, secret: &[u8]) -> Result<Vec<u8>, String> {
    match level {
        Level::MlKem512 => kem512::public_key(secret),
        Level::MlKem768 => kem768::public_key(secret),
        Level::MlKem1024 => kem1024::public_key(secret),
    }
}

/// Encapsulates a fresh shared secret for a public key, with the given 32 bytes of randomness.
pub fn encapsulate(
    level: Level,
    public: &[u8],
    randomness: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    if public.len() != level.public_key_length() {
        return Err(format!(
            "public key must be {} bytes",
            level.public_key_length()
        ));
    }
    match level {
        Level::MlKem512 => kem512::encapsulate(public, randomness),
        Level::MlKem768 => kem768::encapsulate(public, randomness),
        Level::MlKem1024 => kem1024::encapsulate(public, randomness),
    }
}

/// Recovers the shared secret. A changed ciphertext gives an unrelated secret (implicit rejection), not an error.
pub fn decapsulate(
    level: Level,
    secret: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if ciphertext.len() != level.ciphertext_length() {
        return Err(format!(
            "ciphertext must be {} bytes",
            level.ciphertext_length()
        ));
    }
    match level {
        Level::MlKem512 => kem512::decapsulate(secret, ciphertext),
        Level::MlKem768 => kem768::decapsulate(secret, ciphertext),
        Level::MlKem1024 => kem1024::decapsulate(secret, ciphertext),
    }
}

fn wiped<T>(result: Result<T, String>, secrets: &mut [&mut Vec<u8>]) -> Result<T, JsValue> {
    for secret in secrets.iter_mut() {
        secret.zeroize();
    }
    result.map_err(|error| JsValue::from_str(&error))
}

#[wasm_bindgen]
pub fn mlkem_public_key(level: u32, mut secret: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let result = Level::from_number(level).and_then(|level| public_key(level, &secret));
    wiped(result, &mut [&mut secret])
}

/// Returns the ciphertext followed by the 32 byte shared secret.
#[wasm_bindgen]
pub fn mlkem_encapsulate(
    level: u32,
    public: Vec<u8>,
    mut randomness: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let result = Level::from_number(level)
        .and_then(|level| encapsulate(level, &public, &randomness))
        .map(|(ciphertext, shared)| [ciphertext.as_slice(), shared.as_slice()].concat());
    wiped(result, &mut [&mut randomness])
}

#[wasm_bindgen]
pub fn mlkem_decapsulate(
    level: u32,
    mut secret: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let result = Level::from_number(level)
        .and_then(|level| decapsulate(level, &secret, &ciphertext))
        .map(|shared| shared.to_vec());
    wiped(result, &mut [&mut secret])
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{Decapsulate, ExpandedDecapsulationKey, MlKem512, MlKem768, MlKem1024};
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        #[serde(rename = "keyGen")]
        key_gen: Vec<KeyGen>,
        encapsulation: Vec<Encapsulation>,
        decapsulation: Vec<Decapsulation>,
        #[serde(rename = "encapsulationKeyCheck")]
        key_check: Vec<KeyCheck>,
    }

    #[derive(Deserialize)]
    struct KeyGen {
        level: u32,
        seed: String,
        ek: String,
    }

    #[derive(Deserialize)]
    struct Encapsulation {
        level: u32,
        #[serde(rename = "tcId")]
        id: u32,
        ek: String,
        m: String,
        c: String,
        k: String,
    }

    #[derive(Deserialize)]
    struct Decapsulation {
        level: u32,
        #[serde(rename = "tcId")]
        id: u32,
        dk: String,
        c: String,
        k: String,
    }

    #[derive(Deserialize)]
    struct KeyCheck {
        level: u32,
        #[serde(rename = "tcId")]
        id: u32,
        ek: String,
        valid: bool,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../tests/test-vectors.json")).unwrap()
    }

    fn bytes(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    fn level(number: u32) -> Level {
        Level::from_number(number).unwrap()
    }

    /// NIST gives expanded decapsulation keys. Passky only uses seeds, so this path exists for the tests.
    #[allow(deprecated)]
    fn decapsulate_expanded(level: u32, dk: &[u8], c: &[u8]) -> Vec<u8> {
        macro_rules! run {
            ($kem:ty, $module:ident) => {{
                let key = ml_kem::$module::DecapsulationKey::from_expanded(
                    &ExpandedDecapsulationKey::<$kem>::try_from(dk).unwrap(),
                )
                .unwrap();
                key.decapsulate(&ml_kem::$module::Ciphertext::try_from(c).unwrap())
                    .to_vec()
            }};
        }
        match level {
            512 => run!(MlKem512, ml_kem_512),
            768 => run!(MlKem768, ml_kem_768),
            _ => run!(MlKem1024, ml_kem_1024),
        }
    }

    #[test]
    fn matches_the_nist_key_generation_vectors() {
        for vector in vectors().key_gen {
            assert_eq!(
                public_key(level(vector.level), &bytes(&vector.seed)).unwrap(),
                bytes(&vector.ek)
            );
        }
    }

    #[test]
    fn matches_the_nist_encapsulation_vectors() {
        for vector in vectors().encapsulation {
            let (ciphertext, shared) =
                encapsulate(level(vector.level), &bytes(&vector.ek), &bytes(&vector.m)).unwrap();
            assert_eq!(ciphertext, bytes(&vector.c), "test case {}", vector.id);
            assert_eq!(*shared, bytes(&vector.k), "test case {}", vector.id);
        }
    }

    #[test]
    fn matches_the_nist_decapsulation_vectors_with_implicit_rejection() {
        for vector in vectors().decapsulation {
            assert_eq!(
                decapsulate_expanded(vector.level, &bytes(&vector.dk), &bytes(&vector.c)),
                bytes(&vector.k),
                "test case {}",
                vector.id
            );
        }
    }

    #[test]
    fn refuses_the_invalid_nist_encapsulation_keys() {
        for vector in vectors().key_check {
            let result = encapsulate(
                level(vector.level),
                &bytes(&vector.ek),
                &[0; RANDOMNESS_LENGTH],
            );
            assert_eq!(result.is_ok(), vector.valid, "test case {}", vector.id);
            if !vector.valid {
                assert_eq!(result.unwrap_err(), "public key is invalid");
            }
        }
    }

    #[test]
    fn both_sides_agree_at_every_level_and_a_change_gives_another_secret() {
        for level in [Level::MlKem512, Level::MlKem768, Level::MlKem1024] {
            let secret = [7; SECRET_KEY_LENGTH];
            let public = public_key(level, &secret).unwrap();
            let (ciphertext, shared) =
                encapsulate(level, &public, &[1; RANDOMNESS_LENGTH]).unwrap();

            assert_eq!(public.len(), level.public_key_length());
            assert_eq!(ciphertext.len(), level.ciphertext_length());
            assert_eq!(shared.len(), SHARED_SECRET_LENGTH);
            assert_eq!(decapsulate(level, &secret, &ciphertext).unwrap(), shared);
            assert_ne!(
                encapsulate(level, &public, &[2; RANDOMNESS_LENGTH])
                    .unwrap()
                    .1,
                shared
            );

            let mut changed = ciphertext.clone();
            changed[0] ^= 1;
            assert_ne!(decapsulate(level, &secret, &changed).unwrap(), shared);
            assert_ne!(
                decapsulate(level, &[8; SECRET_KEY_LENGTH], &ciphertext).unwrap(),
                shared
            );
        }
    }

    #[test]
    fn refuses_wrong_lengths_and_levels() {
        let public = public_key(Level::MlKem768, &[7; SECRET_KEY_LENGTH]).unwrap();

        assert_eq!(
            Level::from_number(769),
            Err("level must be 512, 768 or 1024".to_string())
        );
        assert_eq!(
            public_key(Level::MlKem768, &[0; 63]),
            Err("secret key must be 64 bytes".to_string())
        );
        assert_eq!(
            encapsulate(Level::MlKem768, &public[1..], &[0; 32]).unwrap_err(),
            "public key must be 1184 bytes"
        );
        assert_eq!(
            encapsulate(Level::MlKem1024, &public, &[0; 32]).unwrap_err(),
            "public key must be 1568 bytes"
        );
        assert_eq!(
            encapsulate(Level::MlKem768, &public, &[0; 31]).unwrap_err(),
            "randomness must be 32 bytes"
        );
        assert_eq!(
            decapsulate(Level::MlKem768, &[0; 64], &[0; 1087]).unwrap_err(),
            "ciphertext must be 1088 bytes"
        );
        assert_eq!(
            decapsulate(Level::MlKem768, &[0; 65], &[0; 1088]).unwrap_err(),
            "secret key must be 64 bytes"
        );
    }
}
