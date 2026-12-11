# Explicit algorithm 1 JCA signature services

The experimental BC provider exposes these case-insensitive names:

- `NONEwithOZMST286-ALG1-BE-MINIMAL`: exactly 32 prehash bytes.
- `OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL`: streaming explicit-S-box algorithm 2 digest and algorithm 1 signature.

This wraps the existing lightweight algorithm 1 message signer. It does not
assign a production parameter set, OID alias or ASN.1 encoding. The signature
bytes use the existing fixed-width BE prototype transport described in
OZMST286_ALG1_MESSAGE.md. The supplied source editions and security limitations
of that implementation still apply.

Set an `OZMST286Algorithm1SignatureSpec` before initializing the signature. It
requires the explicit 128-nibble S-box, `Encoding.BE_MINIMAL` and a control value
(or null for the public-generator profile). The spec owns its table and returns
clones. Control is checked against the numerical key's q during initialization.

```java
Signature signer = Signature.getInstance(
    "OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL",
    new BouncyCastleProvider());
signer.setParameter(new OZMST286Algorithm1SignatureSpec(
    explicitSbox, OZMST286Algorithm1MessageSigner.Encoding.BE_MINIMAL, control));
signer.initSign(new BCOZMST286Algorithm1PrivateKey(privateParameters));
signer.update(message);
byte[] value = signer.sign();
// Verification uses BCOZMST286Algorithm1PublicKey and initVerify.
```

The numerical key wrappers are in `jcajce.provider.asymmetric.ozmst`. They
retain the immutable lightweight parameter objects. Both key types return null
for `getEncoded` and `getFormat`, and explicitly reject Java serialization:
even a public numerical domain contains profile values whose portable handling
has not been established. There is no KeyFactory, encoded AlgorithmParameters,
certificate, CSR, PKCS#8 or PFX integration for these services.

Changing parameters after successful initialization is rejected; create a new
Signature instance for a different profile. Reinitialization clears previous
input and key references. A failed initialization leaves the underlying signer
uninitialized. Successful sign/verify resets input while retaining its profile.
The inherited SecureRandom overload follows the deterministic nonce profile;
it does not select an alternate nonce algorithm. Legacy string parameter APIs
are rejected. `getParameters()` returns null because no encoding is assigned.

Invalid prehash lengths produce SignatureException and clear buffered input.
Wrong key types, absent profiles, out-of-domain control and BC service-constraint
failures produce InvalidKeyException. Variable-time arithmetic and managed
immutable integer erasure limitations remain; this is not a security audit.

## Validation

A complete core/provider source compilation with Java 8 API targeting on the
Windows JDK 17 host passes all 69 scoped O'zMSt JUnit tests, including four new
JCA methods. They exercise all 40 oracle records through Signature.getInstance,
exact prehash bytes, altered/truncated signatures, message/prehash equivalence,
case-insensitive service names, direct ByteBuffer updates, offset output, reuse,
profile ownership, required profiles, failed-init recovery, short outputs,
serialization rejection, BC constraints and the existing Ed25519 service.
This does not establish execution on an actual Java 8 host, full BC CI, production
PKI interoperability or upstream acceptance.

Native Linux validation of commit 66a2612c6e09edc049eda3e76a8952f4e58a72b5
also passes all 69 scoped tests under Temurin 17.0.21.1+2 with Java 8 API
targeting. Three child processes reject a modified signature, malformed integer
and truncated oracle. All 10,499 exported source files still match the canonical
Git archive after building. The retained root is
`/var/tmp/ozmst-java-factory.lOew46`; class hashes and detailed runtime evidence
are recorded in the separate review workspace's
`interop/java-alg1-factory-validation.json`.

## Actual Java 8 compatibility milestone

Fresh export d06424ee5a7eaa006c120e3dab0773621a1ab0cb is now compiled and
executed on native Linux Temurin 1.8.0_514-b01 (VM 25.514-b01), beyond Java 8
API targeting on JDK 17. All 69 scoped O‘zMSt JUnit tests pass, including the JCA
40-record oracle and lifecycle/rejection tests. The existing GOST28147 control
passes. The shared digest/MAC/cipher corpus passes 2,328 overlapping comparisons;
these are derived/regression counts, not 2,328 independent official vectors.
Four standalone PKI prerequisite tests also pass with the pinned BC 1.84 operator
jars, including the existing Ed25519 CSR positive/alteration control. This does
not establish current EJBCA/SignServer application support on Java 8.

All 10,499 exported regular source files match the canonical archive after
execution. All 5,855 compiled class files use Java class-file major version 52.
Retained root: `/var/tmp/ozmst-java8-compatibility.fE7AiM`. The official Temurin
archive is privately cached and SHA-256 checked against release metadata:
27eda854481d20806d918b30cdd417c6bed4fd15882e24f3595dc8ae7fb5d095.
No runtime was installed system-wide. Detailed evidence and runner hashes:
interop/java8-compatibility-validation.json in the separate roadmap workspace.
Whole BC modules, Windows Java 8, other architectures, full CI, production PKI
and security review remain separate gates.
