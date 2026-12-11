# Scoped O‘zMSt compatibility automation

This repository-contained command builds the normal core/provider source trees,
the scoped OZMST JUnit classes, an existing GOST28147 regression and the shared
digest/MAC/cipher runners. It uses no Styx source, local review checkout, supplied
PDF, application server or production parameter assignment.

Requirements: Python 3.9+ and a JDK. The workflow defines tests for Temurin 8, 17 and 21 on
Ubuntu 24.04 and Windows Server 2022. All runs compile Java 8 API/class-file scope:
JDK 8 uses its actual boot classes; newer JDKs use --release 8. The selected compiler
and runtime majors must agree, and every generated class is checked for major 52.

```text
python ci/ozmst/run.py --output /absolute/new-output-directory --expected-java-major 8
python ci/ozmst/run.py --output /absolute/new-output-directory --java-home /absolute/jdk --dependency-directory /absolute/verified-jars
python -m unittest discover -s ci/ozmst -p test_harness.py -v
```

Output must be new and outside the checkout. The JDK defaults to JAVA_HOME or
javac on PATH. With no dependency directory, JUnit 4.13.2 and Hamcrest Core 1.3
are fetched from official Maven Central HTTPS URLs and checked against fixed
SHA-256 values. An explicit offline directory must already contain those exact
jars. No global installation or credentials are required.

The command fails on child-process errors, zero/missing JUnit execution,
changed dependency/corpus/runner bytes, a missing full-corpus result or unexpected
class-file versions. At least 76 executed passing O‘zMSt tests are required.
The six imported corpora total 2,328 overlapping regression comparisons; the
MAC32/width sets overlap, and these are not independent official vectors.
corpus-manifest.json records original/adapted hashes and independent-review
provenance. The four existing runner sources gain only an MIT notice and LF
normalization; no algorithm behavior changes. The scoped JUnit suite separately
covers the 40-record algorithm 1 signature oracle and its API/profile boundaries.

Four harness tests exercise real failing/empty child processes and changed
dependencies so a successful build or status text cannot masquerade as executed
tests. Logs and validation.json retain exact tool versions, commands, exit codes,
dependency hashes, executed counts and class-file checks. Failure writes an
incomplete report. The workflow uploads logs/reports only, not jars, source PDFs,
private runtime caches or compiled provider artifacts.

The six-job GitHub workflow uses immutable official action commits, read-only
repository permissions and checkout without persisted credentials. It has push,
pull-request path filters and manual dispatch. Adding it locally does not mean
hosted jobs have run; no push or dispatch is performed by this change.

Local command validation passes on Windows JDK 17 and native Linux JDK 8,
including all 69 tests and 2,328 corpus comparisons. Windows paths with spaces
and both online verified/offline dependency paths are exercised. Other workflow
matrix combinations and hosted execution remain to be verified.

This is scoped core/provider automation, not complete BC CI, production O‘zMSt
conformance, secret-lifecycle/side-channel certification, PKI or upstream approval.
The source/profile limitations in the OZMST documentation still apply. This work
is AI-assisted; disclose that when submitting under CONTRIBUTING.md. No upstream
submission or contributor-rights representation is made by these local tests.

## Recorded local workflow-command validation

Fresh canonical exports of Java c01ce777b62fd5c07338aa2f1fe7d2dbb7c6b511
and C# 44b3fc81b9712ef26e5f20847451567b4a055b76 execute these commands
successfully on native Linux, auditing 10,515 Java and 3,286 C# source files
unchanged after testing. Java 8 passes 69 scoped tests and 2,328 overlapping
corpus cases. C# net6.0 passes 62 tests plus both actual-target 40-case consumers
and eight precise malformed-oracle rejections. Both four-method harness failure
suites pass. Retained root: `/var/tmp/ozmst-bc-canonical-ci.sJfOSe`.

Windows executes the same Java command on JDK 17 (69 tests/2,328 cases) and the
C# command for net6.0/net461/net472 (62 tests each). The modern C# run exercises
both target consumers and eight rejections; Framework targets use the actual
installed 4.8-compatible host and verify copied target DLLs. Online verified
Java dependencies, offline caches and Windows output paths containing spaces are
exercised. actionlint 1.7.12 reports no workflow errors (optional shellcheck and
pyflakes unavailable/disabled). Source, tool/dependency and result hashes are
recorded in the separate roadmap's interop/bc-scoped-ci-local-validation.json.
No hosted job was pushed/dispatched, and the other declared OS/JDK combinations
and full upstream suites remain unverified.


Algorithm 2 now has required numerical-domain and failed-initialization coverage.
See OZMST286_ALG2_DOMAINS.md. Earlier 69/62-test results remain evidence for their
original revisions. Current Java selection requires the domain test class and
74 passing tests. Current C# selection requires all four domain/state methods,
at least 66 results, unique test IDs and explicit Passed outcomes matching the
TRX counters. This prevents an old or duplicated result set replacing the new
coverage. Generic GOST behavior and established wire prototypes remain unchanged.

## Current nonce failure regression (2026-11-30)

At least 76 scoped JUnit methods must execute and pass, including the two new
controlled nonce range/failure methods in OZMST286Algorithm2DomainTest. The Ozmst
wrapper bounds complete-signature logical RNG calls at 128 and invalidates state
after failure. Lightweight and JCA message routes verify recovery and existing
encodings; generic GOST math is unchanged. The 128 bound is local resource policy,
not an official vector or production parameter. Earlier 74-test records are
historical and remain valid only for their recorded revisions.

## Local runtime-major matrix (2026-11-30)

Code 97203364e18c9545e41dd8e219e2ed619057e38e passes the scoped command on
actual Windows and native Linux JDK 8, 17 and 21. Each cell executes 76 JUnit
methods, the GOST control and 2,328 overlapping corpus cases; every generated class
has Java8 major 52. JDK21 emits 5,853 classes, while JDK8/17 emit 5,861. The eight
differences are synthetic helpers in existing generic engines/digests, as verified
by javap; they do not represent missing Ozmst classes. Do not require identical
synthetic-class counts across compilers.

The added Windows8/21 and Linux21 toolchains are private portable distributions
verified against official Adoptium archive hashes. Native Linux17 reuses the
retained private Temurin runtime. Linux21 license-file links were safely
materialized as contained regular files; no archive links or system installation
were created. All 10,517 canonical Linux source files remain unchanged. This
closes local JDK-major coverage, not the exact hosted OS matrix, full BC modules,
multi-release JARs, production profiles, security review or upstream acceptance.
Exact runtimes/patches, provenance and excluded extraction/parser attempts are in
the separate review workspace interop/java-local-runtime-matrix-validation.json.

## Upstream suite discovery

AllTestsOZMST follows the upstream JUnit3 suite convention and adapts the
existing JUnit4 tests. Its TestSetup decoration keeps suite selection intact
when Gradle applies both AllTest* and the nested-class exclusion. A plain
JUnit4 suite or undecorated TestSuite is filtered to zero tests in that setup. It registers the fourteen existing scoped test classes;
the scoped runner compiles and executes that same suite and rejects missing,
duplicate or unregistered classes. This closes a discovery gap without changing
algorithm code, upstream test filters or adding production profile assumptions.
A future OZMST*Test class must also be added to this suite.

A focused Gradle selection on the recorded integration now executes all fourteen
classes and all 76 tests. The existing upstream filters remain unchanged.
