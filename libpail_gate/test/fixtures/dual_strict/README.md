# Fixture: one dual-signed token and three altered copies

Input of `test/test_dual_strict.cpp`. Made once by an issuer test with throwaway keys
generated in that run; the private keys were never written to a file. The two public keys
appear in no key list or trust bundle.

| File | What it is |
|---|---|
| `original.bin` | the token body, a serialized `pail.v1.ActionToken` (robot `robot-1`, 30 s of validity from 1797048220797 ms) |
| `valid.bin` | the signature envelope: header, the same body, the Ed25519 signature and the ML-DSA-65 signature |
| `ed.bin` | `valid.bin` with one bit of the Ed25519 signature flipped |
| `ml.bin` | `valid.bin` with one bit of the ML-DSA-65 signature flipped |
| `body.bin` | `valid.bin` with one bit of the body inside the envelope flipped |
| `ed.der` | the Ed25519 public key (SubjectPublicKeyInfo) |
| `ml.der` | the ML-DSA-65 public key (SubjectPublicKeyInfo) |

The token is expired by its own dates. The test passes the time to the verifier, so it does
not depend on the clock of the machine.
