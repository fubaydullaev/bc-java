# Experimental algorithm 1 Java Signer adapters

`OZMST286Algorithm1MessageSigner` implements BC's lightweight `Signer` interface
for messages and exactly-32-byte external prehashes. It uses the same deliberate
BE-MINIMAL/algorithm-2-hash prototype as OpenSSL/Botan. Explicit JCA services
are documented in OZMST286_ALG1_JCA.md. No production OID, ASN.1,
CSR/certificate/PFX or production byte profile is registered.

Construct `OZMST286Algorithm1Parameters(p,q,R,g)` explicitly, then
`OZMST286Algorithm1PrivateKeyParameters(x,u,parameters)` or
`OZMST286Algorithm1PublicKeyParameters(y,z,parameters)`. Domain size limits are
p=256..4096 bits, q=255..256 bits; probable-prime tests use certainty 128 and the
integer core checks the group/order relation. Public keys must be nonidentity
subgroup values; private values satisfy the source ranges and derive their
public pair. These checks do not approve a production domain. u=1 requires a
public generator; that protocol decision remains the caller's responsibility.
Annex A's 1021-bit modulus is a numerical fixture, not a software production
default under the supplied document's p>2^1023 requirement.

A signer constructor requires all profile arguments:

```
new OZMST286Algorithm1MessageSigner(explicitSbox,
    OZMST286Algorithm1MessageSigner.Encoding.BE_MINIMAL,
    OZMST286Algorithm1MessageSigner.InputMode.MESSAGE, null);
```

Use PREHASH instead for externally computed input. A positive control R1 selects
session mode; null selects no-session mode. `init(true,privateKey)` selects signing
and `init(false,publicKey)` verification. ParametersWithRandom is accepted for
compatibility; deterministic signing does not request that RNG. There is no
implicit domain generator or production profile. Explicit key-pair generation
is described below; x/u imports remain supported.

Message hashing uses the owned 128-nibble explicit S-box. Digest octets become an
unsigned BE integer. The nonce callback encodes m+(1+mR)c in minimal unsigned BE
(zero is one zero octet), hashes it with the same OZMST285 algorithm 2 table, and
interprets the hash as BE. All zero/equation retries use the existing bounded
integer core (128 attempts). Signatures are r[P]||s[Q] and optional y1[P], where
P/Q are modulus/order byte widths; all components are fixed-width BE. There is
no equal-width DSA/DER assumption. Verification checks exact length and canonical
integer/subgroup ranges.

Updates may mix single bytes and arrays. PREHASH bounds apply across updates;
short, oversized or invalid-offset input fails and resets buffered state for
reuse. Finishing consumes/reset input even for malformed signatures or math
failure. `reset()` retains the key. `clear()` releases key references and input,
while retaining the explicit profile/table/control for later initialization.
Every failed initialization invalidates the previous key. Constructors/init/core
operations honor BC CryptoServicesRegistrar constraints with zero asserted
security strength; a rejecting policy cannot leave an old key active after init.

Keys/domain values are immutable; tables are cloned. Owned byte prehash/nonce
buffers are cleared where possible. Immutable BigInteger values, references held
by callers and runtime copies cannot be guaranteed wiped, including secret R/g
or control values in source-defined modes. Arithmetic remains variable-time.
No side-channel/security review or production certification is claimed.

Windows JDK17 passes 36 targeted JUnit methods including five new adapter tests.
Both modes match all 40 independent Java/OpenSSL/Botan profile signatures;
streamed binary/empty messages, message/prehash equivalence, single-byte updates,
malformed signatures, prehash recovery, ownership/reset/clear, wrong keys/profile
and policy-change failure are tested. Source PDF edition is O‘z DSt 1092:2009;
this establishes the stated prototype behavior, not full 2024 conformance or
upstream acceptance. Fresh native Linux validation of code 5cb96c2 also passes
all 36 methods, the existing GOST28147 regression and the 2,328-case
digest/MAC/cipher corpus. Temurin 17.0.21.1+2 compiles with --release 8;
this is selected coverage, not the entire BC upstream suite.

Required test resource:
`prov/src/test/resources/org/bouncycastle/jce/provider/test/ozmst286-alg1-be-java.vec`.
Canonical LF SHA-256:
`ec5bdd6a0efc08855aaa342d920becdc7aae980ca1066ddd2686c6517ef3a326`.
Session/profile records are derived regressions, not official session vectors.
The independent integer API remains documented in OZMST286_ALG1.md.


## Explicit-domain key generation (2026-11-24)

The algorithm 1 key-pair generator implements the library's lightweight generator
interface. Its generation parameters require a caller RNG, already validated
explicit domain and an explicit PUBLIC_GENERATOR / PRIVATE_GENERATOR mode (C#:
PublicGenerator / PrivateGenerator). No numerical production domain is selected.
The API's reported security strength is zero: domain size does not establish an
approved security level for this prototype.

Source section 5.2.2 requires x in [2,q-1]; private-generator mode independently
samples u in [2,q-1], while public-generator mode fixes u=1 and thus z=g. The
caller must choose that public-generator protocol deliberately. Sampling masks
unused high bits and rejects out-of-range candidates without modulo reduction.
Each scalar has a 128-draw bound; exhaustion or RNG failure throws without
returning a key pair. Temporary random byte arrays are cleared in finally blocks,
including RNG exceptions. Immutable integer scalars/runtime copies remain
unwipeable; variable-time and production-domain limitations still apply.

Generation before initialization fails. A failed initialization clears the old
configuration. Repeated calls obtain fresh scalars from the configured RNG;
reinitialization changes mode explicitly. Java checks zero-strength KEYGEN
constraints at initialization and generation as well as the core key derivation.
C# does not claim a Java constraint API.

Tests recreate all 40 independent profile key pairs from controlled entropy and
match their public values and exact signatures. They also exercise both modes
with system RNG, q/zero/one rejection, lower/upper accepted endpoints, exact RNG
calls, rejection exhaustion, populated-buffer RNG exceptions, cleanup, invalid
options and failed-init recovery. Java additionally checks changed constraints.
Windows passes the combined 39-method suite (eight adapter/generator methods).
Fresh native Linux export 9d5dac4326742338b57e7ef1423c53250e2b53d4 passes
39 methods, the GOST28147 regression and the existing 2,328-case corpus. The
native source is a git archive of that commit, compiled with --release 8 under
Temurin 17.0.21.1+2. Numerical domain generation now has a separate experimental API described in
OZMST286_ALG1_DOMAIN.md. Explicit JCA services are documented separately;
production PKI profiles and security review remain separate requirements.

Explicit in-memory JCA signature integration is documented in OZMST286_ALG1_JCA.md.
Production PKI encodings remain unavailable.
