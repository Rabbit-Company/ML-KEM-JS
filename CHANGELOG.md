# Changelog

## 1.0.0

- First release: key generation, encapsulation and decapsulation with ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), built from RustCrypto `ml-kem` 0.3 and compiled to WebAssembly.
- Secret keys are 64 byte FIPS 203 seeds. Public keys are checked as FIPS 203 requires, and decapsulation uses implicit rejection.
- Secret keys and randomness are wiped from WebAssembly memory after every call.
- Tested against the NIST ACVP test vectors.
