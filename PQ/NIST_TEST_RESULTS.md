# ML-DSA-44 and Plonky3 verification report

**Overall result — REQUIRED CHECKS PASSED**

These tests use official NIST ACVP test vectors.
Passing these tests does not constitute NIST certification,
CAVP validation, or FIPS 140-3 module validation.

## Run information

| Field | Value |
| --- | --- |
| Test start | 2026-12-16 20:55:02 UTC |
| Repository | https://github.com/CypherTroopers/PQ-CypherBFT_testnet |
| Branch | publicTestNet |
| Git commit SHA | 97849a87663e002271d14c2c360c3e98b2781845 |
| Working tree at start (excluding the generated report) | ?? PQ/nist_test.go / ?? PQ/nist_test.sh / ?? PQ/testdata/acvp_test.go |
| Operating system | Ubuntu 24.04.5 LTS / 6.8.0-155-generic |
| CPU architecture | x86_64 |
| Logical CPU count | 12 |
| CPU model | AMD EPYC Processor (with IBPB) |
| CPU core count (OS topology) | 12 |
| RAM | 47.05 GiB |
| PQ/nist_test.sh SHA-256 | 3167eff0995d0111338196a2425df84b1a17120ceaa36994fe1927f6d320c499 |
| PQ/nist_test.go SHA-256 | 53801ff31cb2410fe40e3312ad3d84f09dc7835865ea9befe1d80488caf6f4d3 |
| PQ/testdata/acvp_test.go SHA-256 | a5d7b0917aefafdb45f7bf780a223469bc2c7e3c28caa6344edc3411543e7591 |
| Go version | go version go1.27.5 linux/amd64 |
| Python version | 3.12.3 |
| GOFIPS140 | off |
| Rust version | rustc 1.100.1 (20ddd0171 2026-11-25) |
| Cargo version | cargo 1.100.1 (3acc79c0c 2026-11-05) |
| GOMAXPROCS / RAYON_NUM_THREADS | 6 |
| crypto/fips140.Enabled() | false |
| Report time | 2026-12-16 20:57:39 UTC |
| Execution time | 157.367 s |

## Test results

| Suite | Total test cases | Passed | Failed | Skipped | Unsupported | Not run |
| --- | --- | --- | --- | --- | --- | --- |
| Direct • keyGen/tg1 | 25 | 25 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg1 pure deterministic | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg2 preHash deterministic | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg7 internal mu deterministic | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg8 internal message deterministic | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg13 pure randomized | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg14 preHash randomized | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg19 internal mu randomized | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigGen/tg20 internal message randomized | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigVer/tg1 pure | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigVer/tg2 preHash | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigVer/tg7 internal mu | 15 | 15 | 0 | 0 | 0 | 0 |
| Direct • sigVer/tg8 internal message | 15 | 15 | 0 | 0 | 0 | 0 |
| Go standard • crypto/mldsa leaves | 1465 | 1462 | 0 | 3 | 0 | 0 |
| Go standard • TestACVP harness | 1 | 1 | 0 | 0 | 0 | 0 |
| Rust AIR • dynamic_committee_lengths | 1 | 1 | 0 | 0 | 0 | 0 |
| Rust AIR • rejects_malformed_inputs | 1 | 1 | 0 | 0 | 0 | 0 |
| Rust AIR • trace_mutations | 1 | 1 | 0 | 0 | 0 | 0 |
| Rust AIR • accepted sigVer | 9 | 9 | 0 | 0 | 0 | 0 |
| Rust AIR • rejected sigVer | 36 | 36 | 0 | 0 | 0 | 0 |
| Rust AIR • HashML-DSA outside the existing test | 15 | 0 | 0 | 0 | 15 | 0 |
| STARK proof • invalid_trace_proof_is_rejected | 1 | 1 | 0 | 0 | 0 | 0 |
| CypherBFT • existing HotStuff tests | 4 | 4 | 0 | 0 | 0 | 0 |
| Go public ML-DSA-44 API | 12 | 12 | 0 | 0 | 0 | 0 |
| CypherBFT • 7 seats | 19 | 19 | 0 | 0 | 0 | 0 |
| STARK proof • 7 seats | 4 | 4 | 0 | 0 | 0 | 0 |
| CypherBFT • 21 seats | 19 | 19 | 0 | 0 | 0 | 0 |
| STARK proof • 21 seats | 4 | 4 | 0 | 0 | 0 | 0 |
| **Total** | 1797 | 1779 | 0 | 3 | 15 | 0 |

Counts use individual direct vectors, Go leaf tests, Rust sigVer decisions and other individual Rust tests. Parent test names and timings add no cases. SKIP and UNSUPPORTED contribute zero passes. Missing required cases, unexpected skips, failed commands and mismatched counts make the run unsuccessful. The Rust scope covers pure and internal signatures. The additional prehash vectors apply to the Go adapter only.

## NIST test vector source

[FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) Algorithms 1–8 and the [ACVP ML-DSA specification](https://pages.nist.gov/ACVP/draft-celi-acvp-ml-dsa.html) define the operations and inputs.

[NIST ACVP-Server at `c719d09ba78c58c8a2083f0967c23fafb2e088bc`](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files). Only ML-DSA-44 groups are in scope. All six file digests must match the pinned values before use.

| Input | SHA-256 | Pin |
| --- | --- | --- |
| [ML-DSA-keyGen-FIPS204/prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/prompt.json) | `e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953` | match |
| [ML-DSA-keyGen-FIPS204/expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/expectedResults.json) | `2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85` | match |
| [ML-DSA-sigGen-FIPS204/prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/prompt.json) | `ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6` | match |
| [ML-DSA-sigGen-FIPS204/expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/expectedResults.json) | `17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261` | match |
| [ML-DSA-sigVer-FIPS204/prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json) | `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` | match |
| [ML-DSA-sigVer-FIPS204/expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/expectedResults.json) | `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013` | match |

## Direct vectors and Go standard tests

Each direct case matches the operation, group and case IDs. KeyGen checks both the 32-byte seed API and the 2,560-byte encoded secret key. SigGen compares the complete 2,420-byte signature. Pure SigVer calls `crypto/mldsa.Verify`, including the ACVP context. SigGen also verifies generated pure signatures through that API.

The public API cannot import ACVP's encoded secret key, inject the supplied randomness into Sign, or verify a supplied mu directly. A Go test overlay adds only `PQ/testdata/acvp_test.go` to the toolchain's ML-DSA test package. The existing Go implementation's test hooks handle sk and rnd, and its internal external-mu functions handle supplied or recomputed representatives. For HashML-DSA a test adapter formats the context, digest OID and prehash under Algorithms 4 and 5. This does not add native HashML-DSA support to CypherBFT.

Go's built-in suites use their own inputs and parameter sets. Intentional randomized Wycheproof skips are reported separately and require a passing counterpart in the same execution.

- Direct sigVer observed 12 acceptances and 48 rejections, including HashML-DSA.
- SKIP TestSignSeedWycheproof/mldsa_44_sign_seed_test.json_#90_randomized_valid_signature. Separate case TestMLDSASignSeedRandomizedWycheproof/mldsa_44_sign_seed_test.json_#90_randomized_valid_signature returned PASS.
- SKIP TestSignSeedWycheproof/mldsa_65_sign_seed_test.json_#109_randomized_valid_signature. Separate case TestMLDSASignSeedRandomizedWycheproof/mldsa_65_sign_seed_test.json_#109_randomized_valid_signature returned PASS.
- SKIP TestSignSeedWycheproof/mldsa_87_sign_seed_test.json_#100_randomized_valid_signature. Separate case TestMLDSASignSeedRandomizedWycheproof/mldsa_87_sign_seed_test.json_#100_randomized_valid_signature returned PASS.
- Go TestACVP reported 40 checks matching expectations across its own algorithms. This counts as one Go test, not additional direct ML-DSA-44 vectors.
- Go TestACVP dependency boringssl.googlesource.com/boringssl.git@v0.0.0-20260422110153-4ccbe2adaf4f
- Go TestACVP dependency github.com/geomys/acvp-testdata@v0.0.0-20260526143807-16992c4b1561
- Rust tests::nist_sigver observed 9 valid and 36 invalid signatures (45 total).

### Go public API with temporary keys

| Check | Result |
| --- | --- |
| sizes | PASS |
| restore_seed | PASS |
| randomized_sign_matching_context | PASS |
| context_limits | PASS |
| wrong_context | PASS |
| wrong_message | PASS |
| bad_signature | PASS |
| zero_signature | PASS |
| short_signature | PASS |
| long_signature | PASS |
| public_key_1311 | PASS |
| public_key_1313 | PASS |

## CypherBFT Integration Tests

Synthetic committees use disposable keys and an encrypted wallet in a temporary directory. Tests call `wallet.go`, `enrollment.go`, `consensus.go` and `audit.go`. The existing HotStuff test also exercises the production quorum calculation. These are local tests without live nodes.

| Check | 7 seats / 5 signatures | 21 seats / 14 signatures |
| --- | --- | --- |
| wallet | PASS | PASS |
| enroll_and_translate | PASS | PASS |
| votes | PASS | PASS |
| valid_qc | PASS | PASS |
| registration_vote_contexts | PASS | PASS |
| registration_chain_id | PASS | PASS |
| chain_id | PASS | PASS |
| view | PASS | PASS |
| committee_hash | PASS | PASS |
| phase | PASS | PASS |
| duplicate_member | PASS | PASS |
| duplicate_signer | PASS | PASS |
| below_quorum | PASS | PASS |
| short_mask | PASS | PASS |
| long_mask | PASS | PASS |
| mask_padding | PASS | PASS |
| mask_wrong_signer | PASS | PASS |
| mask_count | PASS | PASS |
| tampered_qc | PASS | PASS |
| HotStuff dual=false | PASS | PASS |
| HotStuff dual=true | PASS | PASS |

## Rust AIR constraints and STARK proofs

The existing `tests::nist_sigver` checks decoding, witness construction and AIR constraints for pure and internal signatures. Early rejection can occur before constraint evaluation. Each input is replicated across five lanes for this test only. HashML-DSA groups are UNSUPPORTED in this Rust test. No STARK proof is claimed for any individual ACVP vector.

The release-only `tests::invalid_trace_proof_is_rejected` creates a proof from a corrupted trace and checks rejection. Separately, `Audit.Prove` runs the compiled Plonky3 worker and a mandatory self-check. `Audit.Verify` runs in a fresh process. The mutation test flips one bit without changing the proof length, requires worker rejection and verifies the unchanged proof again. Audit input includes the original signatures. The binding test submits the same proof with a second valid QC over the same message and signer set. Changing one randomized signature must invalidate the proof.

| Check | 7 seats / 5 signatures | 21 seats / 14 signatures |
| --- | --- | --- |
| proof_generate | PASS | PASS |
| proof_verify | PASS | PASS |
| proof_tamper | PASS | PASS |
| proof_binding | PASS | PASS |

## Performance observations

Timings do not affect conformance. Go averages cover 100 operations each on disposable data. Each committee has one proof sample. Worker generation comes from the production timer rounded to milliseconds. The combined time includes its mandatory verification. Independent verification includes process startup. On Linux, GNU time records peak RSS of the largest process in each committee run, including child workers. This is not a sum across processes.

| ML-DSA-44 operation | Mean (us) |
| --- | --- |
| keygen | 328.035 |
| sign | 486.153 |
| verify | 134.472 |

| Seats | QC verify mean (ms) | Generation (ms) | Generation + self-check (ms) | Independent verify (ms) | Proof size (bytes) | Peak RSS (MiB) |
| --- | --- | --- | --- | --- | --- | --- |
| 7 | 0.623 | 3,226 | 3,442.446 | 170.405 | 4,030,509 | 2,275.148 |
| 21 | 1.749 | 12,712 | 13,216.071 | 540.389 | 4,090,953 | 9,061.645 |

## Test commands

Run `bash PQ/nist_test.sh` from the repository root. `$RUN` denotes a fresh temporary directory. The runner uses `GOFLAGS=-mod=readonly -buildvcs=false` and `GOWORK=off`, resolves the Go toolchain selected by go.mod and isolates the Go build cache, the standard test module cache, Cargo target, overlay and ACVP files. It sets `ACVP_DIR=$RUN`. The timer wraps measured binaries when available.

| Stage | Exit | Seconds | Command |
| --- | --- | --- | --- |
| Fetch keyGen prompt | 0 | 0.441 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-keyGen-prompt.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/prompt.json` |
| Fetch keyGen expectedResults | 0 | 1.312 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-keyGen-expectedResults.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/expectedResults.json` |
| Fetch sigGen prompt | 0 | 1.462 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-sigGen-prompt.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/prompt.json` |
| Fetch sigGen expectedResults | 0 | 1.326 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-sigGen-expectedResults.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/expectedResults.json` |
| Fetch sigVer prompt | 0 | 0.105 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-sigVer-prompt.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json` |
| Fetch sigVer expectedResults | 0 | 0.197 | `curl -q --fail --silent --show-error --location --proto =https --retry 2 --connect-timeout 15 --max-time 180 --output $RUN/nist-sigVer-expectedResults.json https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/expectedResults.json` |
| Pinned ACVP vectors | 0 | 9.521 | `go test -count=1 -v -overlay=$RUN/overlay.json -run '^TestCypherACVP44$' crypto/internal/fips140/mldsa` |
| Go standard crypto/mldsa | 0 | 32.097 | `go test -count=1 -v crypto/mldsa` |
| Go standard TestACVP | 0 | 17.951 | `go test -short=false -count=1 -v -timeout=20m -run '^TestACVP$' crypto/internal/fips140test` |
| tests::dynamic_committee_lengths | 0 | 21.029 | `cargo test --release --locked --manifest-path PQ/air/Cargo.toml tests::dynamic_committee_lengths -- --exact --nocapture --test-threads=1` |
| tests::rejects_malformed_inputs | 0 | 0.160 | `cargo test --release --locked --manifest-path PQ/air/Cargo.toml tests::rejects_malformed_inputs -- --exact --nocapture --test-threads=1` |
| tests::trace_mutations | 0 | 0.799 | `cargo test --release --locked --manifest-path PQ/air/Cargo.toml tests::trace_mutations -- --exact --nocapture --test-threads=1` |
| tests::nist_sigver | 0 | 3.237 | `cargo test --release --locked --manifest-path PQ/air/Cargo.toml tests::nist_sigver -- --exact --ignored --nocapture --test-threads=1` |
| tests::invalid_trace_proof_is_rejected | 0 | 3.075 | `cargo test --release --locked --manifest-path PQ/air/Cargo.toml tests::invalid_trace_proof_is_rejected -- --exact --ignored --nocapture --test-threads=1` |
| HotStuff (7 and 21) | 0 | 23.025 | `go test -count=1 -v -run '^TestPQHotStuff$/^(7\|21)$' ./reconfig/hotstuff` |
| Build matched qc | 0 | 16.176 | `cargo build --release --locked --manifest-path PQ/air/Cargo.toml` |
| Build PQ tests | 0 | 2.112 | `go test -c -tags nist -o $RUN/target/release/pq.test ./PQ` |
| Go ML-DSA-44 public API | 0 | 0.119 | `$RUN/target/release/pq.test -test.count=1 -test.timeout=6m -test.v -test.run '^TestMLDSA44API$'` |
| CypherBFT 7 seats | 0 | 5.485 | `$RUN/target/release/pq.test -test.count=1 -test.timeout=6m -test.v -test.run '^TestCypherBFT$/^7$'` |
| CypherBFT 21 seats | 0 | 17.096 | `$RUN/target/release/pq.test -test.count=1 -test.timeout=6m -test.v -test.run '^TestCypherBFT$/^21$'` |
