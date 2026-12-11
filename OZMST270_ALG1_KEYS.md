# Explicit algorithm 1 functional-key preparation

Updated 2026-11-25. Experimental Java helper in `core/src/main/java/org/bouncycastle/crypto/generators/OZMST270Algorithm1KeyMaterial.java`.

```java
byte[] first = OZMST270Algorithm1KeyMaterial.prepare(key32, initialHash);
byte[] next = OZMST270Algorithm1KeyMaterial.refresh(first, refreshHash);
```

Pass explicit callbacks; no hash/profile default is installed. Prepare accepts
32 bytes (K || initial_hash(K)) or 64 bytes (owned K || Kf copy; no hash call).
Refresh requires 64 bytes and calls refresh_hash(K,previous_Kf), retaining K.
Every hash must return exactly 32 output bytes. Refresh timing, fresh CBC IVs and
peer synchronization belong to the caller's protocol. Cipher initialization
remains separate and may reject unsupported short session expansion material.

The source is the supplied 270:2024 sections 5.2.2.1.1 / 5.5. The necessary
production 256-bit keyed-hash binding is unresolved; this helper does not choose
HMAC, truncation or a production OID to resolve it. The shared transcript's
SHA-256/HMAC-SHA-256 bindings are TEST examples only, not official vectors.

Four keys, three material states and both schedule interpretations produce
24 independent-reference block outputs. Mandatory fixtures also exercise the
actual helper/cipher boundary. Callback argument order, output-length rejection,
invalid inputs before callbacks, ownership and failure/cleanup are tested.
See the separate review packet reference/OZMST270_KEY_PREPARATION.md and
interop/README.md for source revisions, exact observed results and limitations.

This is local implementation evidence, not production certification, an EVP/JCA/
PKI mapping, complete CI or upstream acceptance. Variable-time arithmetic and
managed/runtime/caller memory copies still require security review.

Callbacks write an owned 32-byte scratch output and return its byte count.
Owned input/output scratch arrays are cleared on return/exception; callback
exceptions propagate. Returned arrays belong to the caller. No complete managed
runtime erasure guarantee is made. No new factory registration is added.

Verified at code d1c8b9d: 49 selected JUnit methods pass Windows and fresh native
Linux, compiled with Java 8 compatibility. Existing 2,328 overlapping cipher/
hash/MAC corpus cases and native signature regressions pass. The shared required
resource is prov/src/test/resources/org/bouncycastle/jce/provider/test/
ozmst270-key-preparation.vec. Five new methods cover this helper.
