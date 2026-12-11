# Experimental algorithm 1 numerical domain generator

OZMST286Algorithm1ParametersGenerator adds bounded p/q/R/g generation satisfying
the supplied 1092:2009 sections 5.2.1–5.2.2 numerical constraints. The source
filename says 286-2024; its internal edition is 2009. This is a disclosed sampling
construction, not a prescribed standard prime-generation algorithm, approved
production domain or OID assignment. It remains variable-time and unreviewed.

Every constructor argument is explicit:

```java
OZMST286Algorithm1ParametersGenerator gen =
    new OZMST286Algorithm1ParametersGenerator(1024, 256,
        OZMST286Algorithm1ParametersGenerator.ModulePolicy.SOFTWARE_HYBRID_HARDWARE,
        callerSecureRandom,
        new OZMST286Algorithm1ParametersGenerator.GenerationLimits(65536, 2048, 1048576));
OZMST286Algorithm1Parameters domain = gen.generateParameters();
```

SOFTWARE_HYBRID_HARDWARE requires 1024..4096 p bits; SPECIAL_HARDWARE requires
256..4096 p bits. q is 255 or 256 bits and p must be wider. SPECIAL_HARDWARE here
selects numerical bounds only: it supplies no physical module or required
256-bit keyed-hash binding. No hash, nonce encoding or PKI profile is inferred
from a generated domain. Existing prototype message signers require separate
explicit profile choices. Domain imports retain their separate fixture bounds.

The generator samples exact-width odd q candidates and p=2tq+1 candidates from the
complete cofactor interval for the requested modulus width. Small intervals are
sampled without replacement; a per-order trial bound then resamples q. Uniform
range sampling masks high bits and rejects out-of-range candidates without modulo
reduction. Every SecureRandom.nextBytes call, including rejected samples and a
singleton-interval draw, consumes the global draw budget. Randomness exceptions
propagate; there is no alternate RNG for candidate/R/g sampling.

Small-divisor checks precede 64 Miller–Rabin rounds using BC Primes' existing
isMRProbablePrimeToBase and bases sampled from the caller RNG. The result is
additionally imported through OZMST286Algorithm1Parameters, retaining its existing
JDK probable-prime/structural checks. Those final checks have their own internal
primality implementation; they do not supply generation candidates or fallback
entropy. Budget counts cover this generator's candidates and explicit RNG calls.

R is sampled in [1,q-1]; natural h in [1,p-1] excludes the singular image 1+Rh=0.
The multiplicative isomorphism f_R(a)=1+Ra computes g=h\((p-1)/q). Identity and
invalid q-order results reject. The reference implementation independently uses
binary parametric powering; controlled-entropy traces match all p/q/R/g/h and
cofactor outputs, as well as candidate/draw counts.

GenerationLimits accepts 1..65536 total candidates, 1..65536 modulus attempts per
order and 1..4194304 RNG calls. They are implementation resource limits, not
standard parameters. Exhaustion throws with no partial result. generateParameters
returns a validated domain; generateWithProvenance returns that domain plus h,
cofactor, policy and counters. Reuse starts a new budget and advances the caller
RNG to generate fresh domains. No result/provenance is cached by the generator.

Random byte arrays clear on accepted/rejected samples, exhausted budgets and RNG
exceptions after writing. Immutable BigIntegers, caller RNG state and runtime
copies cannot be reliably erased. R/g/h may be sensitive under the selected
source-defined protocol. Constraints are checked at construction and generation
with zero asserted strength and KEYGEN purpose; final domain checks also retain
their existing constraint hooks.

Under independent uniform bases the 64-round test gives at most 2^-128 composite
acceptance per candidate, not for the overall generation procedure. A union bound
across 65536 candidates gives at most 2^-112 before considering final import
checks. Test traces deliberately use public controlled values, not CSPRNG entropy
or probabilistic security evidence. This is not a primality certificate, domain
security assessment, constant-time implementation or production certification.

## Validation

Five new JUnit methods pass on Windows JDK17 with --release 8, making 44 selected
methods in the combined OZMST suite. Required controlled-entropy resources cover:

- software 1024/256-bit and special-hardware-sized 256/255-bit outputs matching
  the independent Python construction;
- composite order/modulus rejection including a Miller–Rabin witness beyond the
  small-divisor filter, small-interval order resampling, singular
  and identity generator rejection, and complete trace consumption;
- an extra raw out-of-range sample, exact physical RNG counts, global exhaustion
  and clearing after populated-buffer RNG exceptions;
- invalid policies/sizes/limits and constraints changed after construction;
- fresh software-domain generation, both key-generator modes and message
  signatures/changed-message rejection with and without session controls.

Initial committed-source export afa266e also passes 44 methods on native Linux,
the existing GOST28147 regression and all 2,328 digest/MAC/cipher cases. The final
large-composite trace refinement passes the five generator methods on Windows;
fresh final export 9f2507a06ff8b9defed28fed0cebd50d42461730 also passes all
44 methods, GOST28147 and the 2,328-case corpus on Linux. The committed source
was exported into /tmp/ozmst-managed.8LANfn/java-domain-generator-final-validation
and compiled under Temurin 17.0.21.1+2 with --release 8. These counts overlap
previous prototype suites and do not represent new official vectors.
Mandatory fixture SHA-256 values:

- ozmst286-domain-entropy-1024-256.vec: 5c523df0488b8e6271345a82ea7afde8d216c6afcf8c0ca9b8922d48b8f2b37b
- ozmst286-domain-entropy-256-255.vec: f5e4ff4998dfd7f7a47d58575be3c20cf66d34b3c98f5832ef3c5226f848d337

No production parameters, hardware hash binding, JCA/PKI serialization or upstream
acceptance is established. C#/OpenSSL/Botan native domain-generator ports and
full security/upstream CI requirements remain separate roadmap work.
