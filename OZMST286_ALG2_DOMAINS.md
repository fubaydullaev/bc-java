# Algorithm 2 numerical-domain validation

The supplied intended 286 source is internally O'z DSt 1092:2009. Section 5.2.3
requires prime p>2^255, prime order 2^254<q<2^256, nonzero G with [q]G=0,
cardinality w=h*q with integer h>=1 and w!=p, j different from 0/1728 and
p^i mod q !=1 for every i=1..B with B>=31. It permits an implementation-selected
upper p bound. This Ozmst prototype selects a 256-bit p cap and B=31, matching
its independently checked numerical interoperability fixtures. It does not
assign production curve/S-box OIDs or ASN.1/CSR/PFX profiles.

Ozmst signer initialization now checks prime-field/bounds/primality, nonzero
a/b, nonsingularity, generator and public-point subgroup membership, exact h*q
Hasse cardinality, anomalous groups and embedding degree. Under the selected
bounds q>4*sqrt(p), so the Hasse interval contains at most one multiple of q.
The valid order-q generator establishes that q divides the actual cardinality,
proving the declared h. Only h=1..4 can fit these bounds. When generic EC domain
metadata omits h, its unique value is computed from this interval and checked;
no named production parameter is guessed. Inconsistent supplied h rejects.

A failed initialization clears the previous lightweight signer before key type,
domain or backend checks. Operations then fail until a valid key is initialized.
The explicit message factory also invalidates before generic message-wrapper
key checks. Normal scalar normalization and established signature byte formats
are unchanged. Existing generic GOST code/initialization behavior is preserved;
these extra admissibility rules apply only to the Ozmst wrapper.

The new test uses seven common mathematical fixtures, with the corpus SHA in
its source: Annex B and a valid cofactor-four domain, plus genuine groups
excluded for a 255-bit field, anomalous cardinality, embedding degree two and
j=0/1728. They were independently checked with Python affine arithmetic and
OpenSSL primality/group operations. They are derived regression cases, not
additional official vectors or production parameter assignments. Private scalar
one makes public-key relationships explicit. Tests cover both signing and
verification, randomized wrappers, rejected types/domains, empty-scalar recovery,
cofactor inference/mismatch and wrong generator/public subgroup membership.
A curve without stored order metadata is used for the off-subgroup cases so the
Ozmst check is exercised rather than relying solely on generic point validation.

Managed immutable integer/key objects are released normally; clearing a signer
reference does not promise physical erasure of every managed copy. These checks
are not a constant-time audit or overall standards conformance certificate.

## Java message and provider entry points

The plain message factory keeps r||s encoding. The JCA test-digest route retains
its existing s||r encoding. Its Ozmst subtype replaces its signer before key
conversion, maps invalid key/domain arguments to InvalidKeyException, and cannot
reuse a prior key after conversion or validation fails. The generic GOST route
does not execute this reset path. Five new JUnit methods cover the common domain
matrix, failed-init recovery, optional metadata/subgroups, the message factory
and JCA private/public initialization and key-conversion failures. Initial
Windows JDK17 results: 74 scoped tests, existing GOST control and 2,328 overlapping
common corpus cases pass. Native/other-target validation is recorded separately.

## Nonce retry and failure policy (2026-11-30)

The generic Java GOST sampler already rejects k=0 and k>=q, as required by the
supplied section 7.2. The Ozmst-only SecureRandom adapter now limits a complete
signature to 128 logical source nextBytes calls, including candidate/r/s retries.
This is a resource policy, not a standard parameter. It wraps the caller/default
source without seeding or choosing a substitute. Exceptions propagate and an
incomplete signing operation invalidates the Ozmst delegate until init. Failed
source output buffers are cleared. Immutable BigInteger storage and constant-time
behavior remain separate security-review questions.

Derived controlled-scalar tests cover zero/q/q+1 rejection on both admitted test
groups, k=1 equations, rejected-candidate and s=0 exhaustion, source exception,
successful reuse and explicit message/JCA failure recovery. The retry regression
first demonstrated acceptance of a valid 129th draw before this resource bound.
Generic GOST source and existing raw/message/JCA encoding conventions are unchanged.
