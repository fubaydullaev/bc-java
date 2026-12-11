# Explicit 128-bit nibble-transform kernel

Updated 2026-11-25. `OZMST285Algorithm1_128Core.transform` in `core/src/main/java/org/bouncycastle/crypto/digests/OZMST285Algorithm1_128Core.java` processes four 16-byte inputs:
current state, next explicitly framed block, current round key and original key.
It returns an owned 32-byte result: next state[16] || next round key[16].

The source is the supplied 285-named PDF, internally O'z DSt 1106:2009, sections
6.1/6.2. Packed bytes are HIGH nibble first, row-major 4x8 elements. Literal
second-nibble R (LOW nibble of original_key[0]) must be 4,6,8 or 10; the first
nibble may be odd. XOR compression, the parameterized powers/mixing/shifts and
ten rounds match the independent Python modular-inverse reference.

This result contains a SENSITIVE WORKING ROUND KEY. It is not a 256-bit digest,
MAC tag or wire/PKI format, and cannot supply the unresolved keyed-hash binding
for algorithm 270/286. No padding, length/checksum trailer or complete message
hash/MAC is added. Full original-key matrix approval remains a separate gate.

Caller inputs remain unchanged, including when they alias. Invalid sizes/R
reject without a partial result. Owned scratch is cleared on success/failure;
returned storage belongs to the caller. Complete runtime/CPU/caller-copy erasure
and constant-time behavior are not established.

The required 96-record corpus covers four R values, eight patterns and three
chained blocks. SHA-256:
785421530e7913e068a941018a06601e4fb252a6357be2649fecf69c45786098.
It is derived TEST data, not an official vector suite. 57 selected JUnit methods pass Windows/native Linux, including four new kernel tests and its minimum-strength constraint rejection.
Do not sum overlapping assertions as official vectors. No complete CI/security
review or upstream acceptance is claimed.

See the separate review packet reference/OZMST285_128_KERNEL.md and
interop/README.md for code/runtime/assembly hashes and reproduction.

Java honors CryptoServicesRegistrar with zero asserted strength for this
unreviewed kernel; a minimum-strength policy can reject it. This does not
measure actual cryptographic strength. Three malformed corpus processes reject
precisely on both platforms. Owned nibble arrays are cleared in finally scopes;
managed runtime copies cannot be guaranteed erased. No Digest/JCA factory added.
