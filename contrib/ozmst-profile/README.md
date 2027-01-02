# Candidate Ozmst profile evidence checks

This shared tool does not install a national parameter table or register a
production OID. It inspects local public DER/PEM certificate and CSR metadata
and compares it to an explicitly provided candidate profile. No private keys,
certificate subject values, public-key bytes or signature bytes are printed.
The checker does not contact the network or verify signatures or trust chains.

Run the synthetic tests:

    python -B contrib/ozmst-profile/test_profile_evidence.py

Inspect a public PKCS#10 or X.509 sample (choose its actual type):

    python -B contrib/ozmst-profile/profile_evidence.py --kind csr --sample sample.csr
    python -B contrib/ozmst-profile/profile_evidence.py --kind certificate --sample sample.cer

Provide `--profile path/to/profile.json` to check explicitly supplied numerical
parameters and, optionally, compare the sample's encoding. The file must
contain `source` (authority, document, reference strings), `curve` (oid, p,
a, b, q, gx, gy unsigned hex strings, h integer), `hash` (oid, sbox_hex:
128 explicit K1..K8 bytes), optionally `cipher` with the same fields,
`signature_profile_oid`, and `pki` with separate `public_key` and `signature`
entries. Each PKI entry specifies `oid`, `parameter_der` (complete lowercase
hex DER, or JSON null for absent), `encoding` (raw, octet_string, or
der_integer_pair), and either exact `payload_bytes` or maximum
`integer_bytes` for the pair. All identifiers must be specified explicitly.

The checker exercises the previously implemented numerical domain bounds
(256-bit field, 255/256-bit order, cofactor 1..4), probable-prime, generator and
subgroup checks, substitution byte range, and exact sample OID/parameter
DER and public-key/signature payload shape. It reports possible octet-string
and integer-pair shapes without inferring which one an issuer intends.
These checks do not verify authority, security, certificate signatures,
private-key encoding or production-profile approval. The test profile is
synthetic and its illustrative OID association must never be used as a
production mapping.

## Outstanding authoritative data

The published OID names give identifiers, not the underlying numerical curve
or S-box definitions. We still need the authoritative tables and binding
rules for A/B/C/D and XchA/B/C, hash test/A, cipher test/A, and combined
signature test/A/B/C/D; the exact DER AlgorithmIdentifier, SPKI, PKCS#8,
signature and CMS encodings; and public issuer test specimens with expected
verification results. The 128-bit hash text describes 16-byte message
blocks, two 32-byte trailers and two trailer blocks. It requires clarification
of the actual serialized trailer sequence, checksum modulus and byte order.
The explicit-trailer adapter in the crypto forks accepts a caller-selected
32- or 64-byte byte sequence and does not assign a production interpretation.

Sources checked on 2026-12-21 include the locally retained standard text, the
[2026 research paper](https://al-fargoniy.uz/index.php/journal/article/view/1399)
and the [official E-IMZO documents page](https://e-imzo.soliq.uz/documents/).
None of these observations establishes a complete authoritative profile.
The supplied standards PDFs and CNG code are excluded.

## Published research interpretation of 128-bit framing

Orif Allanov's 2026 cryptanalysis of Ozmst 285:2024 algorithm 1 (pp. 259–260)
describes two trailer blocks, checksum reduction modulo the block width,
big-endian length encoding and initialization from the first block. This
supports studying a two-trailer 128-bit interpretation alongside the
literal 256-bit trailer widths in the standard text. The paper also reports
cryptanalytic concerns about the 128-bit mode.

The research-only helper emits a 32-byte trailer: 16-byte bit length followed
by 16-byte checksum. It counts the original message length, zero fills a
partial final block, and reduces the checksum modulo 2^128. The caller
explicitly chooses the checksum byte order for both block interpretation
and serialization; the reviewed research does not settle this detail.

    python -B contrib/ozmst-profile/framing128.py message.bin --checksum-byte-order big
    python -B contrib/ozmst-profile/test_framing128.py

The result can be supplied to existing explicitly framed crypto adapters.
The cases are independent serialization tests, not official known-answer
vectors. The helper selects no default production profile and makes no
claim of deployment security or authoritative OID binding.

Source: https://al-fargoniy.uz/index.php/journal/article/view/1399

## Public GOST reference comparison

RFC 4357 sections 11.1, 11.2 and 11.4 publish GOST reference parameters
under the original Russian OIDs. The numerical catalog contains six curve
identifiers (including exchange aliases), two digest S-boxes and five
cipher S-boxes. S-box nibbles are unpacked and transposed into K1..K8 row
order, and the curve cofactor is inferred from the Hasse interval and q.
Exact numerical matches can be compared against any explicitly supplied
candidate profile. An equal value does not establish an Ozmst OID binding.

    python -B contrib/ozmst-profile/reference_compare.py --profile candidate.json
    python -B contrib/ozmst-profile/reference_compare.py --sample sample.cer --kind certificate
    python -B contrib/ozmst-profile/test_reference_compare.py

The certificate shape check compares the RFC 4491 structural convention,
including an encapsulated 64-octet public key, two parameter OIDs, a raw
64-octet signature, and omitted signature parameters. It does not infer
coordinate or scalar byte order from lengths. The public RFC 4491 section
4.2 example certificate uses its original GOST OIDs and has a verified
self-signature with little-endian x||y, big-endian s||r and a little-endian
digest integer. The test fixture's TBSCertificate digest was computed
with the explicit RFC 4357 CryptoPro hash table using the independent
libsodium digest implementation. The Python arithmetic checks the fixture
and rejects two altered inputs. No certificate trust-chain validation or
national-profile assignment is implied.

Sources: https://www.rfc-editor.org/rfc/rfc4357 and
https://www.rfc-editor.org/rfc/rfc4491#section-4.2.

Independent native checks exercised all six original RFC curve identifiers
with the three private scalars 1, 2 and q-1 and six boundary digest values:
108 generated signatures verified and 108 zero-signature inputs rejected.
The same companion verified the public RFC 4491 signature after explicit
byte-order conversion, and the public Annex C test-table fixture exactly
matches RFC 4357 digest TestParamSet. These are scoped reference checks. The five RFC cipher tables each passed 16 direct-reference block comparisons and decryption round trips (80 each).

## Public specimen candidate search and legacy E-IMZO evidence

The public ImzoKit SDK's legacy mobile hash vectors identify the CryptoPro
digest table. Independently hashing its published eleven byte-input tests with
our native explicit-table implementation matched ten with RFC 4357 digest
OID 1.2.643.2.2.30.1; the test table 1.2.643.2.2.30.0 matched none. The
empty-message case differed: the current explicit-table implementation
absorbs an extra zero block, while the public SDK expects the conventional
two-trailer empty digest. This is a legacy compatibility observation; it
does not identify a production Ozmst 285:2024 parameter OID. Existing
explicit-table API behavior has been preserved.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

For a public DER CSR or self-issued X.509 certificate, the candidate search
uses the supplied Ozmst-enabled libsodium library to hash the actual signed
DER using both RFC 4357 digest tables. It enumerates the four distinct
reference curves (retaining the aliases), raw or OCTET STRING key
encodings, coordinate order and byte order, raw or DER pair signature
encodings, scalar order and digest integer byte order. It accepts matches
only after curve/subgroup validation and signature verification.

    python -B contrib/ozmst-profile/candidate_pki_search.py --sample public.csr --kind csr --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_candidate_pki_search.py

The synthetic CSR has explicitly invented national OID associations for
testing and contains no real subject identity. Its digests were calculated
using the native explicit-table hash implementation. No private key,
subject attributes, public key values or signature bytes from an input
specimen are printed. A match is evidence about that specimen and the
finite reference catalog; no match may mean the specimen uses another
curve, table, encoding or algorithm. Certificate chain trust and national
production assignments are outside this search.

Public E-IMZO download and documentation pages and the government-issued
certificate registry law were reviewed. No publicly downloadable,
independently authenticated Ozmst 2024 DER specimen or numeric production
crosswalk was established by that search. Existing standards PDFs are
local and are excluded from the published test artifacts.

Reproduce the legacy vector comparison using the pinned public JSON linked
above (download it separately):

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll

The synthetic CSR and RFC 4491 public certificate each produced a single
verified candidate combination in a full-message native digest run:
CryptoPro-A/XchA alias pair, CryptoPro digest table, wrapped little-endian
x||y public key, raw big-endian s||r signature, little-endian digest integer.
Only the RFC sample has an independently published GOST encoding.

## Explicit legacy empty-message compatibility

The five crypto implementations expose an explicit two-trailer empty-input
choice. Existing explicit-table constructors/functions and test registrations
retain the extra zero message block for an empty input; all other input
lengths produce identical outputs under the two choices.

- GOST OpenSSL provider: supply uint `ozmst-empty-block=0` with the explicit
  digest initialization parameters, along with the caller's S-box.
- Bouncy Castle Java: `new OZMST285Algorithm2Digest(sBox, false)`.
- Bouncy Castle C#: `new OzMSt285Algorithm2Digest(sBox, false)`.
- Botan: `OZMST285_Alg2_Explicit(sbox, false)` (internal explicit prototype).
- libsodium: `crypto_hash_ozmst285_alg2_ex(..., 0)` or
  `crypto_hash_ozmst285_alg2_final_ex(..., 0)`; the original API retains mode 1.

The Java and C# choice is immutable per digest instance, copied when
creating a copy and retained by reset. Botan new-object and copy operations
preserve the mode. The EVP setting is copied with the context and may be
selected during explicit initialization. The libsodium streaming mode is
selected at finalization without changing the state structure.

The public legacy E-IMZO vector comparison can now be run with the
explicit native option:

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll --legacy-empty

The explicit CryptoPro table matches all eleven public legacy examples
with mode 0. Mode 1 retains its earlier empty digest and matches ten.
This interoperability choice does not bind the national 2024 hash OID;
the caller must continue to supply an explicit table.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

Additional production research (2026-12-22): Presidential resolution PQ-293,
Appendix 2 topic 7, schedules research and implementation of asymmetric
parameter-generation algorithms through 2028. The 2026 Xayitov/Isakov paper
reports research curve construction under Ozmst 286 requirements. These
materials contain no official association of specific national production
curve OIDs with numerical parameters. The public legacy digest evidence
also does not establish the 2024 S-box assignments.

Sources: https://lex.uz/docs/-7067656 and
https://spaceknowladge.com/index.php/JOISR/article/download/6420/6653/12013

## TC26 reference expansion and cross-library interoperability

The extended catalog adds the 256-bit TC26 A curve from RFC 7836 Appendix
A.2 (cofactor four) and the original TC26 B/C/D OIDs from RFC 9215
Appendix C, whose numerical domains equal CryptoPro A/B/C respectively.
The base RFC 4357 catalog remains available separately. The public
specimen scanner now searches five distinct numerical domains under ten
original reference identifiers, preserving aliases. The profile comparator
reports TC26 numerical matches separately. No national Ozmst alias is
assigned. The 2024 national production bindings remain unverified.

The test-only `tc26-cases.vec` contains 36 cases across TC26 A–D with
three deliberately public scalar values and three digest boundary values.
`tc26-signatures.vec` contains 180 generated signatures from the five
independent OpenSSL, Botan, Java, C# and libsodium implementations. The
actual backends completed 900 verification operations and 3,600 invalid
scalar rejections. The standalone Python test independently verifies all
180 signatures and checks the case and participant inventory.

    python -B contrib/ozmst-profile/test_tc26_reference.py
    python -B contrib/ozmst-profile/test_tc26_signature_exchange.py

The public legacy digest corpus `legacy-hash-interop.vec` encodes the
eleven pinned ImzoKit inputs as exact bytes or a deterministic 100,000-byte
pattern. The five actual backends passed all eleven in both compatibility
modes (110 checks). Language-specific runners are included in their
respective crypto forks, with the shared native Python runner available
in every fork. The original-policy empty digest is intentionally
different; all nonempty outputs coincide.

    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll

The C/C++ and managed runners need the Ozmst-enabled provider or the
appropriate fork build. They take the shared vector file as their first
argument. The signature exchange uses public synthetic scalars and
previously verified scoped native/managed backend builds; this evidence
does not establish full upstream test-suite coverage or PKI trust.

Sources: https://www.rfc-editor.org/rfc/rfc7836#appendix-A.2
and https://www.rfc-editor.org/rfc/rfc9215#appendix-C.

## Synthetic PKI signature exchange

The public test corpus contains 180 complete objects produced from 36
synthetic TBS/content inputs with five real signature backends: 60
PKCS#10 CSRs, 80 X.509 certificates (issuer and leaf pairs), and 40
attached CMS SignedData objects with an external signer certificate.
This exercises issuer-key verification, CMS issuer-and-serial binding
and both raw and OCTET STRING public-key encapsulation. Every profile
contains an explicitly selected TC26 reference curve and CryptoPro
digest table. The national OIDs used in these fixtures are deliberately
test-only associations; they must not be used as production mappings.

The narrow explicit verifier checks exact algorithm identifiers,
signed DER/content, signer subgroup membership and signature arithmetic.
It supports direct attached CMS id-data with one signer, no signed
attributes, and a separately supplied signer certificate. It verifies
the certificate issuer name; certificate signatures are tested separately.
It does not perform certificate trust or policy validation.

All 180 synthetic objects verify independently with the native explicit
digest adapter. All extracted signatures were tested through the five
actual cryptographic backends (900 positive, 3600 boundary rejections).
The 36 exact signed-message digests matched all five backends under
both empty-message modes (360 comparisons). OpenSSL and Java/C# ASN.1
PKI parsers each completed 180 byte-for-byte structural DER round trips;
Botan's generic recursive DER decoder also completed 180. These scoped
backend comparisons used the retained verified builds. They do not
establish automatic native national PKI algorithm registration.

    python -B contrib/ozmst-profile/test_pki_exchange.py --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll --vectors contrib/ozmst-profile/pki-hash.vec --count 36
    python -B contrib/ozmst-profile/prepare_pki_exchange.py export --output local-test-folder

The language-specific digest runners take pki-hash.vec and the expected
count 36. The language-specific DER runners consume the generated
pki-der.vec file. The prepare/assemble actions generate the test TBS
inputs and package public test signatures; pki-cases.vec and
pki-signatures.vec record the actual 36 cases and 180 signatures.
No certificate from a real person or an operational private key is
included. The published test scalars are deliberately synthetic.

Public structural specifications:
https://www.rfc-editor.org/rfc/rfc2986,
https://www.rfc-editor.org/rfc/rfc5280, and
https://www.rfc-editor.org/rfc/rfc5652.
Public searches of the national algorithm and parameter OIDs yielded
no authoritative 2024 national curve, S-box or PKI profile assignment.

## Extended CMS, key containers and constrained certificate paths

The explicit-profile CMS verifier supports attached or detached id-data
with one signer, direct signatures or DER signed attributes. It validates
contentType and messageDigest, optional signingTime syntax, attribute
uniqueness and canonical SET ordering, and signs/verifies the universal
SET tag encoding as required by RFC 5652. The caller supplies detached
content and the external signer certificate; missing or mismatched content
and signer identity are rejected.

The bounded leaf-first path checker verifies exact issuer names, validity
intervals, pinned self-signed root, CA BasicConstraints and path length,
KeyUsage keyCertSign if present, and each certificate signature. It requires
a single explicit profile and rejects unsupported critical extensions.
Revocation, full RFC 5280 name/policy constraints and application trust
stores remain outside this prototype.

The synthetic PrivateKeyInfo uses a caller-selected algorithm identifier
and a wrapped 32-byte little-endian scalar. This is an explicitly chosen
test encoding. PKCS8 encryption uses PBES2/PBKDF2-HMAC-SHA256 with AES-256-CBC
and PKCS7 padding. PFX v3 contains one encrypted shrouded private-key bag,
three public X.509 certificate bags, matching localKeyId and an RFC 7292
SHA-256 password integrity MAC. The MAC is verified before key decryption
and the decoded private scalar is checked against the leaf public key.
No operational private keys are included; the fixture password and
private scalars are deliberately public synthetic values.

The shared fixture contains 180 signed objects (60 certificates, 120 CMS
objects, 60 detached), 20 three-certificate chains, and 20 encrypted
PKCS8/PFX sets. All five backend signature implementations verified 900
extracted signatures and rejected 3600 invalid scalar inputs. The 52
exact content/DER hashes passed both modes in all five backends (520
comparisons). OpenSSL, Java/C#, and Botan reproduced 720 DER encodings.
OpenSSL standard PKCS8/PFX APIs, Java/C# parsers with standard crypto,
and the Botan and libsodium native AES adapters decrypted all 20 key
sets. The actual MAC and association checks were exercised.

    python -B contrib/ozmst-profile/test_extended_pki.py --digest path/to/libsodium.dll --aes path/to/libsodium.dll
    python -B contrib/ozmst-profile/prepare_extended_pki.py export --output local-test-folder

The Botan AES bridge is selected explicitly with --botan-bridge (and
--runtime-dir if a Windows runtime DLL directory is required). The
OpenSSL and BC key-container interop runners consume exported
key-containers.vec. The digest runners take extended-hash.vec and the
expected count 52; DER runners consume exported extended-der.vec.
The prepare/assemble actions reproduce synthetic container creation
with freshly generated salts and IVs. The published signatures and
test cases record actual scoped backend exchanges.

This is a constrained interoperability implementation with explicitly
selected test mappings. It does not register national private-key
encoding, certificate trust or production OID defaults. Multiple CMS
signers, embedded signer-certificate/CRL sets, arbitrary content types,
full certificate-path policy and actual hardware/application integration
are still separate work.

Sources: https://www.rfc-editor.org/rfc/rfc5652,
https://www.rfc-editor.org/rfc/rfc5208,
https://www.rfc-editor.org/rfc/rfc7292, and
https://www.rfc-editor.org/rfc/rfc5280.

## Multiple signers and revocation interoperability

The explicit-profile CMS verifier now accepts multiple issuer-and-serial
signers with embedded X.509 certificates and direct complete CRLs. All
signers must validate, roots must be provided independently, and CRL
issuer, validity, signature, key usage and revoked serials are checked.
The corpus contains 36 signature cases and 180 signatures from the five
existing backend implementations, assembled into 20 two-signer groups
with attached, detached and revoked variants.

    python -B contrib/ozmst-profile/test_multi_cms.py --digest path/to/libsodium.dll

This fixture checks valid attached/detached CMS, revoked signers, wrong
content, absent trust, duplicate signer IDs, corrupted CRLs and expired
CRLs. The Java PKIX test bridge uses the standard BC path validator on the
same public synthetic certificates and CRLs (40 accepted, 20 revoked).
The separate application operator test exercises CSR creation, enrollment
verification and tamper rejection (20 each). The OpenSC test fixture
exercises a synthetic PKCS#11 raw-signing session with explicit test key
and vendor mechanism, including size queries, retry and logout.

The bridge registrations are process-local, with synthetic numeric
profiles only. The portable verifier supports bounded direct chains and
direct complete CRLs; generalized CMS certificate choices, indirect/delta
CRLs and all path-policy combinations are outside its scope. Physical
token drivers and deployed CA/signing servers require separate validation.
National curve, S-box and PKI production assignments remain unverified.
Sources: https://www.rfc-editor.org/rfc/rfc5652 and
https://www.rfc-editor.org/rfc/rfc5280.

### Java application interoperability

With the OZmst-enabled BC core/provider classes and matching bcpkix and
bcutil libraries on the Java classpath, compile the three public test
runners in this directory. Run each in a separate JVM:

    java -cp <compiled-classes-and-BC-libraries> PkixExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> ApplicationExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> CmsExplicitInterop multi-cases.vec cms-operator.vec

The CMS runner exercises the real BC CMS operator API. It verifies 80
signers (20 attached and 20 detached two-signer envelopes), checks
embedded object counts and rejects 20 altered detached payloads. These
tests exercise the provider/operator interfaces; they use public
synthetic keys and do not configure or deploy EJBCA or SignServer.

## Additional certificate-path policies and CRL formats

The portable explicit-profile verifier processes complete version 1 and
version 2 CRLs, numbered direct complete/delta pairs, reason codes,
invalidity dates, and key identifiers. It validates both CRL signatures
and validity intervals, requires matching delta/base issuer and authority
key identifiers, rejects incompatible numbering, and processes
removeFromCRL for certificate holds. Unsupported scopes and indirect
CRLs fail closed in this portable verifier.

    python -B contrib/ozmst-profile/test_crl_formats.py --digest path/to/libsodium.dll --signer path/to/ozmst286.dll

The signed fixtures are generated with the published public synthetic
keys and four explicit TC26 candidate curves. They cover version 1
complete CRLs, delta revocation/removal, missing bases, mismatched
authority identifiers, zero CRL number, corrupted signatures, permanent
revocation and unsupported scopes.

The Java application adapter uses BC's standard PKIX validator for
explicit policy, policy mapping, anyPolicy inhibition, DNS name
constraints, delegated CRL issuers, indirect and delta CRLs, and target
constraints. The Java regression exercised 140 valid and 180 invalid
cases. All registrations and numeric curve mappings are synthetic.
The OpenSC dynamic fixture tests the vendor mechanism using a public
scalar, with key discovery, non-exportability checks, signature-size
queries, repeated initialization and independent EC verification.
A physical token and deployed CA/signing-server tests remain pending.

Recent research on O‘zMSt 286:2024 discusses candidate domain generation
and verifiability of international curves. These publications and the
Uzbek draft cryptographic-module requirements do not establish national
production OID assignments or production S-box tables.

References:
- https://www.rfc-editor.org/rfc/rfc5280
- https://spaceknowladge.com/index.php/JOISR/article/view/6421
- https://spaceknowladge.com/index.php/JOISR/article/view/6420
- https://project.tris.uz/doc-list/226

In the Java test classpath from the previous section, compile
PkixPolicyValidator.java and PolicyExplicitInterop.java alongside
PkixExplicitInterop.java. Run the policy suite in a fresh JVM:

    java -cp <compiled-classes-and-BC-libraries> PolicyExplicitInterop multi-cases.vec pkix.vec

PkixPolicyValidator accepts an explicit trust set, leaf-first path,
validation time, initial policy set, revocation options, certificates/CRLs
and optional target selector. The calling application supplies a
configured BC provider; synthetic OID registration is limited to tests.

To reproduce the C# policy corpus, run PolicyExplicitInterop with an
optional third argument, --export. Retain the pipe-delimited case
records, excluding the final result summary. Signatures are newly
generated on each run from the public synthetic fixture keys.

For native cross-library PKIX tests, the numbered complete CA CRL now
includes signed Freshest CRL distribution information, allowing OpenSSL
to select the supplied delta CRL. The Java exporter still validates the
full corpus before completion; no network retrieval is needed.

## Opt-in Java provider and standard PKI APIs

The Java fork exposes algorithm 2 key generation, X.509 and PKCS#8 key
factories, signatures and parameter-specific digests through the standard
JCA APIs. The key factory and key generator use the known algorithm OID
`1.2.860.3.15.2.1.2.1`. A caller supplies each numerical domain, S-box,
curve/hash/signature OID association, and encoding. No production domain
or table association is installed by default.

Configure a BC provider before use:

    BouncyCastleProvider bc = new BouncyCastleProvider();
    bc.configureOzmstAlgorithm2(explicitProfiles);
    Security.addProvider(bc);

Each OZMSTAlgorithm2Profile implements AlgorithmParameterSpec. Use an
instance when a curve has multiple configured hash profiles. An
ECGenParameterSpec containing a configured curve OID also works when that
curve identifies a single profile. Integer key sizes and unconfigured
curves are rejected. Use the profile's signature OID with Signature or
JcaContentSignerBuilder. The standard CSR, CMS, PKIX, X.509 and PKCS#12
APIs use the installed key converters and digest/signature associations.
The wrapped little-endian key representation and big-endian r/s or s/r
signature formats are explicit selectable encodings.

Java server processes can instead set a JVM property before provider
initialization:

    -Dorg.bouncycastle.ozmst.algorithm2.config=/path/to/profile.properties

The file uses ordinary Java properties. Supply a profiles count (1–32)
and the following fields for each zero-based index. Every field is
required. Numbers p, a, b, n, h, gx and gy are unsigned hexadecimal;
sBox contains 256 hexadecimal characters encoding the 128 values of
eight permutation rows. The index prefix is profile.0., profile.1., etc.

| Field | Value |
| --- | --- |
| curveOID | Explicit curve OID |
| hashOID | Explicit hash-parameter OID |
| signatureOID | Explicit signature OID |
| p, a, b, n, h, gx, gy | Explicit domain parameters in hexadecimal |
| sBox | Explicit substitution table |
| keyEncoding | LITTLE_ENDIAN_OCTET_STRING |
| signatureEncoding | BIG_ENDIAN_R_S or BIG_ENDIAN_S_R |

The configuration is immutable within a JVM because the BC X.509 key
converter registry is JVM-wide. Later providers may use the same
configuration but a different association is rejected. A bare digest
OID is available only when exactly one hash parameter is configured;
standard CMS processing selects the parameter-specific digest. Legacy
named test services remain available. Opting into the numeric test OID
binds it to the supplied explicit test profile.

Compile ExplicitProviderInterop.java against the updated BC core, util,
provider and pkix classes, then run with the existing public corpus:

    java -cp "<compiled BC and test classes>" ExplicitProviderInterop multi-cases.vec pkix.vec cms-operator.vec
    java -cp "<compiled BC and test classes>" ExplicitProviderInterop multi-cases.vec pkix.vec cms-operator.vec startup

The second invocation starts the BC provider from a temporary explicit
profile file. Both modes verify 5 key-generation profiles, 60 certificate
signatures, 20 PKCS#10 requests, 40 generated CMS signatures, 20 PKCS#12
roundtrips, 40 accepted and 20 revoked PKIX paths, 80 independent CMS
signer verifications and 88 rejected boundary cases. The original 76
OZmSt unit tests also passed with profile configuration disabled.

The numerical parameters used by these tests are public synthetic
fixtures. Positive enrollment and signing inside the deployed EJBCA
and SignServer applications still require installing the updated BC
provider and compatible application key/profile configuration.

## Local deployment bundle for application integration tests

The explicit Java provider has been tested inside isolated EJBCA and
SignServer installations. Prepare the local, unsigned test JARs using
the matching compiled BC core/provider classes, util/pkix classes, the
source roots, and public stock resource JARs. The bundle is a local test
artifact. It is distinct from a signed upstream BC distribution.

Place the stock application root resource archives (bcprov.jar,
bcutil.jar and bcpkix.jar) in the output directory's stock subdirectory,
named bcprov-root.jar, bcutil-root.jar and bcpkix-root.jar. Then run:

    python -B prepare-deployment-bundle.py BUNDLE CORE_PROV_CLASSES UTIL_PKIX_OVERLAY_CLASSES BASE_SOURCE_ROOT FORK_SOURCE_ROOT .

The script classifies compiled classes by their SourceFile attribute,
creates three local JARs, writes inventories of stock class entries that
are absent from the newer fork, and generates synthetic-profiles.properties
from the public multi-specimens.json and multi-cases.vec files. It does not
copy vendor signatures or multi-release code from the stock archives.

Compile and run ExplicitProviderInterop against just the three resulting
JARs to verify the bundle before mounting it. DeploymentFixture.java can
generate a public synthetic CSR and a disposable PKCS#12 signer from
pkix.vec. Run it with the explicit profile property and pass the input
vector, PKCS#12 output path and CSR output path. The private key is a
public synthetic test scalar and the output is solely for isolated tests.
The SignServer cross-application workflow uses a newly generated key
inside the deployed token and exports only its CSR and public results.

### Linked-signing key CRL rollover

Build this fork's Java provider, then compile LinkedListsInterop.java
with PkixExplicitInterop.java and PkixPolicyValidator.java on the test
classpath. Start a fresh JVM for each order:

    java -cp <test-classpath> LinkedListsInterop multi-cases.vec linked-lists.vec
    java -cp <test-classpath> LinkedListsInterop multi-cases.vec linked-lists.vec --reverse

The record uses the Botan fork's prepare_botan_delta.py --rollover
inventory. It contains three synthetic certificates and 34 CRLs per
row, with 20 explicit test profiles. Validation uses 2026-12-22
00:00:00 UTC. The original issuer is the only anchor. The CA link is
an untrusted certificate, even though it has the same subject name
as the anchor. The reserved .invalid URI is a fixture value. Run
with external CRL retrieval disabled.

Each of 860 cases checks CRL evidence under the supplied signing keys.
The adapter checks the previous leaf and the CA link as separate PKIX
targets and requires every supplied complete key group to pass. Matching
authority identifiers only organize candidates. The path validator
still verifies the certificate and CRL signatures. The mixed-key control
also supplies the different-key delta directly to the provider: a release
from the old key must leave the replacement authority's hold in effect.

The main Java provider excludes the unused reason flag from mandatory
coverage, filters delta candidates by authority identifier and preserves
a permanent base revocation when a delta attempts to remove it. The
runner requires an explicit revoked target for signer and leaf cases,
including the permanent base entry. It checks diagnostic text on this
provider version. This direct, same-name test policy requires independent
checks of both authorities. Default PKIX can stop on the first list with
full coverage. Both orders passed with 160 valid cases, 260 revoked links
and 200 revoked leaves. Sixty cases require a signed conflict diagnostic for
complete, delta and partitioned delta evidence. Duplicate copies of a
complete list or a hold release remain acceptable. These are bounded synthetic tests.

## Named CRL rollover

The offline named-lists.vec corpus covers 51 checks per synthetic profile
(1020 total). Both orders exercise conflicting signed indirect lists
(complete, delta and reason partitions), duplicate copies and wrong-key
alternatives. Conflict cases require the specific provider diagnostic. Only the original issuer is pinned. Cases include a same-name
replacement key, delegated CRL signing, independent signer status, named
distribution points, reason coverage and delta lists. Run NamedInterop with multi-cases.vec and named-lists.vec. For 240 additional checks pass multi-cases.vec issuer-controls.vec --issuer-controls instead. These exercise issuer inheritance, repeated serials, malformed issuer markers and unsupported critical entry extensions.

The fixtures use public test keys and reserved names. They establish no
production parameter assignments or hardware compatibility.

### Signed algorithm parameters

The public synthetic signed-parameters.vec rows contain profile index,
case, target (0 CRL, 1 certificate) and signed DER hex separated by pipes.
Groups of six use one synthetic self-signed anchor. Cases 0, 1 and 2 are
absent parameters, explicit NULL and a different fixture profile,
respectively. Both identifiers are identical in each signed object.
The native provider test re-signed the changed bodies using public test
scalar one and checked each under its expected digest before export.
Only public certificates and CRLs are included. Fresh signatures can vary.

The runner first verifies all 120 bodies independently of their labels.
It then requires 40 accepts and 80 profile rejections. These mappings
apply only to this isolated corpus and do not assign production domains.

Compile SignedParameters.java alongside PkixExplicitInterop.java with the
existing test classpath. Run in a fresh JVM with the compiled test classes
first. The explicit guard checks both AlgorithmIdentifiers because the raw
SignatureSpi receives the message and signature without the surrounding DER.

    java -cp <test-classpath> SignedParameters multi-cases.vec signed-parameters.vec
