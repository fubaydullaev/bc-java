# Hash algorithm 1: R-source selection

Updated 2026-11-25. The supplied 285-named source is internally O'z DSt1106:2009.
Its section 5.1.2 / 6.2.1 selects the second element as R, while Annex A's
published intermediates and digest match the first byte instead. With the
published key c8 6e..., first-byte R=200 yields the published digest
55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6;
second-byte R=110 yields the newly derived
 e89afe3194f916252a6f5c1be1a620fc0feb03ff2f1a091cfca9e4f7fcc5714a.

Both interpretations are now explicit. Historical prototype entry points retain
Annex-first behavior. New code should choose a source; selecting the second
byte is not a claim of complete normative key-generation/profile conformance.
Both reject odd selected R; clause-second also checks R in 10..120. Production
compression/OID/PKI mappings and complete initial key/matrix validation remain
open. No silent change to the published example or existing GOST defaults.

The required 80-record corpus is calculated independently with literal Python
modular inverses; it covers both choices, four keys/tables, empty input, block
boundaries and 1024 bytes. It is derived test evidence, not an official suite.
Copy/reset/streaming/owned parameters and malformed cases are checked. See the
separate review packet reference/OZMST285_R_SOURCE.md for source clauses,
observed results, reproduction and limitations. The 128-bit message/trailer
ambiguity remains unresolved; there is no full 128-bit library hash claim.

Use new OZMST285Algorithm1Digest(key,table,RSource.ANNEX_FIRST_R) or
RSource.CLAUSE_SECOND_R; getRSource() reports it. The two-argument legacy
constructor remains the Annex-first alias. Copy/Memoable reset preserve the
source. Clause-second has a distinct algorithm name; no JCA/OID factory added.

53 selected JUnit methods pass Windows/native Linux; four new methods require
the corpus and test streaming, copy/reset, ownership, failed final and ranges.
The existing 2,328 overlapping native corpus cases and GOST regressions pass.
Variable-time/security, broader platform CI and upstream review remain open.
