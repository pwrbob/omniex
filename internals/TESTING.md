# Testing

Status: v0 plan. Tests are added with the first hash type, not after the full
mode sweep.

## Principles

- CI does not run attacks.
- No C shim, FFI module harness, or long-running server.
- The official hashcat release is the compatibility contract. Start with `8.0.0`.
- John tests cover named format labels only. Ad-hoc `dynamic=...` is out of scope.
- Hashcat or John source is not vendored or committed.
- Linux is the first CI platform.

## Test groups

### 1. Unit tests

Run on every PR and need no external tools.

For each hash type:

- parse a canonical line,
- render it again and compare byte for byte,
- round-trip by parsing the rendered string and rendering it again,
- exercise one invalid value and the boundary values of length- or
  syntax-constrained fields,
- assert `modes()` is a subset of `DESCRIPTOR.all_modes`,
- assert `describe()` has one entry per field and non-empty descriptions.

Property tests:

- arbitrary input never panics,
- parser errors have a stable category and byte offset,
- a number with a leading `+` is refused, and the error points at it; parse
  numbers with `parse::decimal`, `parse::signed_decimal`, `parse::iterations`
  or `FieldReader`, never with `str::parse`,
- `render(parse(hash))` is stable for a fixed target.

Macro tests use `trybuild`:

- missing field doc comment,
- duplicate `rename`,
- invalid slug,
- unknown `#[hash]` key,
- no modes,
- bad `modes_fn`.

### 2. Hashcat conformance

Run on every PR and push. Pin hashcat `8.0.0`. Pull requests check one
canonical vector per hash type; pushes to `main` and manual runs check every
vector. The `--show` checks run in parallel workers; set
`OMNIEX_CONFORMANCE_WORKERS` to change the worker count. `--identify` remains
one exact invocation per vector.

For each mode:

1. Use a canonical line from hashcat's example hashes.
2. Feed each line to omniex, parse it, render it, and compare byte for byte.
3. Run `hashcat --identify` and assert the expected mode is present.
4. Run `hashcat --show -m <mode>` with an empty pot and assert the line loads.

Conformance proves that the serialization is accepted and identified by the
reference tool. It does not crack the hash or prove password equivalence; that
is outside this project's scope.

Hashcat master may be run later as a non-blocking drift signal. It is not part
of v0.

### 3. John conformance

Run on every PR once the harness exists. Pin one stable John jumbo build.

For each named format:

1. Use a canonical line from John's `--list=format-tests`.
2. Parse it, render it, and compare with the expected line.
3. Run `john --show=formats --format=<format>` and assert the format label is
   reported for the line.
4. Where a `*2john` tool exists, compare its output with our rendering or parsed
   fields. If they differ because the tool emits a different format version,
   record the difference in the test case.

John has no supported parse/encode library API. The `--show` check proves
loading, not cryptographic equivalence. That is an accepted limitation of
testing without attacks. OpenCL-only labels are tested for parse/render only;
they do not require a GPU in CI.

### 4. Extraction tests

Add these with the first extractor.

For each extractor:

- extract the artifact and compare with the expected hash type instance,
- render hashcat and John strings and compare with the fixture,
- run `hashcat --identify`,
- test `Probe::Yes`, `Probe::Maybe`, and `Probe::No` on representative inputs,
- test that signatureless matches require `--type` and are not promoted by
  `--all`,
- test explicit `--type`, auto-detection, and every-value extraction when one
  artifact contains several records of the same type,
- test wrong type, truncated file, corrupt header, unsupported version, and
  empty input,
- test that an ambiguous auto-detect lists candidates instead of choosing one,
- test multi-member artifacts and bounded reads when the extractor uses them,
- test that unknown cipher or mode parameters are rejected rather than guessed.

When the pinned John build is available, `scripts/external-samples/run.py` runs
the corresponding `*2john` scripts against the external fixtures and compares
their output to the expected hash strings. Extractors whose reference script is
broken under Python 3, emits a different serialization, or has no reference
script remain covered by fixture tests; the conformance runner documents those
exceptions.

When the cracker builds are available, `tests/extract_cracker_e2e.rs` runs the
full artifact-to-cracker path for fixtures that declare `hashcat` or `john` in
their manifest. Hashcat must identify the declared mode and load it with
`--show`; John must report the declared format with `--show=formats`. Neither
path runs an attack. Use `[[case]]` tables to add another artifact or parameter
set for the same hash type, and `e2e = false` with `e2e_reason` only for a
synthetic serialization the reference cracker genuinely rejects.

Committed fixtures are supplemented by `tests/extract_real_files.rs`, which
creates real artifacts with external tools and extracts them with `omniex`. It
currently generates a 7-Zip-created AES ZIP and compares the result with
`zip2john`. CI runs these tests when the required generator tool is available.

### 5. CLI tests

Use `assert_cmd` or `trycmd` plus `insta` for snapshots:

- parse from argument, file, and stdin,
- hash lists: order, blank lines, CRLF, line-numbered errors, no partial output,
- `identify` with one and multiple candidates,
- `--type` filtering,
- `--format` defaults and `--tool` John output,
- human, hash, and JSON output modes,
- aligned human tables with one rule, bold-on-terminal only, and no tabs,
- mode-list wrapping at narrow widths and the 40x10 minimum terminal size,
- JSON always being one envelope document per invocation,
- exit codes `0`, `1`, and `2`.

## How to add tests for a new hash type

1. Add unit tests next to the type, or in `omniex-core/tests/<slug>.rs`.
   At minimum: canonical parse/render, one boundary case, one invalid case,
   `describe()`, and `modes()` subset.
2. Add the type to the table-driven hashcat conformance test:
   mode, canonical hash, and expected slug.
3. Add the John case if a named format exists: format label and hash. Never
   record a password: that the pairing cracks is checked by hand, outside the
   tests.
4. Add an extraction fixture if the type is extractable.
5. Add a CLI snapshot if the type has a user-visible example.
6. Run:

```text
cargo test --workspace
cargo test --test hashcat_conformance -- --ignored
cargo test --test john_conformance -- --ignored
cargo test --test extract_cracker_e2e -- --ignored
```

Conformance tests are `#[ignore]`d so the fast suite never needs a reference
tool. Run them explicitly with `--ignored`. `scripts/build-hashcat.sh` and
`scripts/build-john.sh` build the pinned versions under `tmp/reference/`; set
`OMNIEX_HASHCAT` and `OMNIEX_JOHN` to the resulting binaries if they are not on
`PATH`.

The conformance tests are table-driven. Small vectors stay inline. Use a fixture
file only when the case is too large or binary.

Set `OMNIEX_CONFORMANCE_MODES` to a comma-separated list of hashcat mode numbers
or John format labels to check only those modes. It is useful while adding a
group of related types; CI leaves it unset and checks everything.

## Fixtures

```text
fixtures/
  hashcat/8.0.0/       # compact canonical vectors, if not inline
  john/<ref>/          # compact John vectors
  artifacts/<slug>/    # binary inputs for extraction tests
```

Each extraction artifact directory has a `manifest.toml`:

```toml
type = "salted-md5"
password = "password"
hashcat = "....:...."
john = "....:...."
generator = "scripts/..."
notes = "optional"
```

`password` records the artifact's password for checking it by hand. No test
reads it: CI never cracks (see Non-goals in `DESIGN.md`), so the
extract-to-cracker tests only ask each tool to load the extracted hashes.

Committed artifacts must be original test data or clearly licensed. They must
not contain real credentials. Large generated corpora are produced in CI and not
committed.

## Coverage

The registry and the vector table in `tests/common/mod.rs` are the source of
truth for hashcat and John coverage. `tests/coverage.rs` enforces it: every
registered type has a conformance vector, every mode in
`HashTypeDescriptor::all_modes` appears in that vector's modes, and the README
badges match the registry counts.

John coverage is measured against `tests/fixtures/john/formats/cpu.txt`, the
pinned build's `--list=formats`, rather than against the registry itself: the
badge counts the CPU formats some type names, out of all of them except the
few `JOHN_EXCLUDED` lists with a reason. A type may also name an OpenCL format
from `opencl.txt`, which comes from the sources because the pinned build has
no OpenCL. Regenerate both with `scripts/john-formats.sh` after moving the pin;
the John conformance suite fails while `cpu.txt` is stale.

### One hash, one type

`tests/registry_rules.rs` keeps a hash from getting a second type:

- a hashcat mode belongs to one type, without exceptions,
- a John format belongs to one type,
- the test line of a type is parsed by that type only,
- a text field does not have a vague name such as `payload` or `data`, which
  usually means that a part of the hash was left unparsed.

`tests/registry_exceptions.toml` lists the exceptions to the last three, each
with a reason, and an entry that is no longer needed fails too. When a rule
fails, merge the types or decode the field. Add an entry only when that is not
possible; a pull request with one waits for a maintainer (`DEVELOPMENT.md`,
"Merging"). The rules do not find a duplicate that shares no mode, format, or
line with the existing type, so the search in `AGENTS.md` stays necessary.

Do not build a separate coverage framework. The registry and test tables are
enough.

## CI and local workflow

| Job | Contents | Blocking |
| --- | --- | --- |
| `lint` | formatting and clippy | yes |
| `docs` | documentation build | yes |
| `tests` | unit, property, CLI, and macro tests; archives the test binaries | yes |
| `ui` | `trybuild` derive diagnostics | yes |
| `msrv` | compile check with Rust 1.90 | yes |
| `audit` | dependency audit against RustSec | yes |
| `secret-scan` | full-history gitleaks scan | yes |
| `hashcat` | conformance against `8.0.0`; two shards on pull requests, four on `main` | yes |
| `john` | conformance against pinned jumbo | yes |
| `external-samples` | extraction against external corpora, four shards; real-file tests in `fixtures` | yes |
| `fuzz` | cargo-fuzz targets, separate `Fuzz` workflow | yes |

The fast suite must run without hashcat or John. Missing reference tools are a
failure when a conformance test is run; an explicit
`OMNIEX_ALLOW_MISSING_REFERENCE=1` turns that into a skipped test with a printed
warning.

`cargo check --workspace --all-targets --locked` runs on the declared MSRV.
Every job runs on every push and pull request; the conformance and
external-sample jobs wait for the fast jobs first through `needs`.

Only `lint`, `docs`, `tests`, `ui`, and `msrv` compile. `tests` uploads two
artifacts: the `omniex` binary, and a `cargo nextest archive` of only the test
binaries later jobs run (`hashcat_conformance`, `john_conformance`,
`extract_cracker_e2e`, and `extract_real_files`). The conformance and sample
jobs run those without a Rust toolchain. A new test binary that a downstream
job runs must be added to the archive step in `ci.yml`. Cargo caches
are saved from `main` only; pull requests restore them. The hashcat and John
builds target a CPU baseline, so their caches are keyed by the build script
alone.

## Definition of done for a mode

- The hash type exists and has doc comments on every field.
- `DESCRIPTOR.all_modes` contains the mode.
- `modes()` returns only modes valid for the test values.
- The slug is valid and unique.
- Unit tests cover canonical, boundary, and invalid input.
- Hashcat conformance passes for the mode.
- John conformance passes where a named John format exists.
- An extraction test exists if the mode is extractable.

## Deferred decisions

These are intentionally not part of v0:

- base64 flavors,
- `--username`, custom separators, and `--hex-salt`,
- hashcat mode availability per release,
- John OpenCL acceptance tests,
- hashcat master drift job,
- full extraction coverage.

## Fuzzing

`extract` reads hostile input: malware samples, corrupt images, and files an
attacker chose. Two layers guard it against panics, hangs, and unbounded
allocation.

### Mutation smoke test

`tests/extract_mutation_smoke.rs` runs in the normal `cargo test` suite. It
mutates every fixture under `tests/fixtures/artifacts/` with a fixed-seed
xorshift generator: bit flips, interesting integers, small length-like fields
replaced by huge values, truncation, splices, deletions, and text fragments
such as unbalanced braces, multi-byte characters, and overflowing numbers.
Each mutated input goes through every probe with the auto-detection read
budget, then through the fixture's own extractor and every extractor whose
probe was confident, and every value is rendered for hashcat and John.

It fails on:

- any panic, including one that detection catches, because a panic hook
  records it;
- a call slower than 5 s, and aborts with the input's name after 120 s;
- a single allocation above 256 MiB, measured by a counting global allocator
  in that test binary.

Every failure names the fixture, the iteration, and the seed. The run is
deterministic, so the same failure reproduces on every machine:

```bash
OMNIEX_MUTATION_CASE=keepass4/sample.kdbx \
OMNIEX_MUTATION_DUMP=tmp/mutations \
cargo test --test extract_mutation_smoke
```

`OMNIEX_MUTATION_CASE` filters by label substring, `OMNIEX_MUTATION_DUMP`
writes every failing input to a directory, and `OMNIEX_MUTATION_ITERATIONS`
changes the number of mutations per fixture (default 16, about 20 s in a
debug build). Raise it locally for a deeper sweep; keep the default fast.

A second test in the same file damages each fixture systematically instead
of randomly, and runs only the fixture's own extractor. It truncates the
fixture at every length up to 256 bytes and at 128 evenly spaced lengths
beyond that. It also finds the aligned words in the first 64 KiB that look
like lengths, counts, or offsets (a 32-bit value up to 1 MiB, otherwise a
16-bit value up to 4 KiB, in either byte order), and shrinks each one in turn
to 0, 1, 4, 8, 16, 32, half its value, and one less. A nested record that
ends before the fields its parser reads, such as an Office `EncryptionInfo`
stream shorter than its fixed header, fails here before fuzzing finds it.
Each fixture gets about 50 ms, judged from its undamaged run; a slower
fixture is sampled evenly down to that budget, but never below 16 inputs.
A failure names the fixture and the damage, for example
`office/standard.docx u32le@0x4f8=8`, and `OMNIEX_MUTATION_CASE` and
`OMNIEX_MUTATION_DUMP` apply to it too. The whole pass takes about 10 s in a
debug build.

### cargo-fuzz targets

`fuzz/` is a cargo-fuzz crate. It is excluded from the workspace and has its
own `Cargo.lock`, so the nightly toolchain and `libfuzzer-sys` never reach the
MSRV, clippy, or audit jobs. Its lockfile starts from the workspace lockfile so
that it fuzzes the same dependency versions that ship.

| Target | Input | Exercises |
| --- | --- | --- |
| `probe_all` | raw artifact bytes | `select` over every extractor, then extract and render the unique match |
| `extract_by_type` | `<slug>\n<artifact>` | one extractor's probe and extract without its probe passing, then render |
| `parse_hash` | UTF-8 hash string | every registered parser, then render, reparse, and render again; the two renderings must match |

Run one locally with the CI limits:

```bash
cargo install cargo-fuzz --version 0.13.2 --locked
rustup toolchain install nightly-2026-12-01 --profile minimal
scripts/fuzz.sh probe_all 300
```

`scripts/fuzz.sh` regenerates seeds with `scripts/fuzz-corpus.sh` (fixture
artifacts, `<slug>\n<artifact>` pairs, and every hash literal in
`tests/common/mod.rs` and the fixture manifests) into `fuzz/seeds/`, grows the
corpus in `fuzz/corpus/<target>/`, and writes failing inputs to
`fuzz/artifacts/<target>/`. None of those directories is committed. It passes
`-rss_limit_mb=2048 -malloc_limit_mb=512 -timeout=10`, so one allocation above
512 MiB is reported as an out-of-memory crash rather than succeeding through
overcommit, and one input that runs for 10 s is a timeout. The fuzz build
keeps AddressSanitizer on because libFuzzer's malloc limit relies on its
allocation hooks. `OMNIEX_FUZZ_ARGS` passes extra libFuzzer flags and
`OMNIEX_FUZZ_MINIMIZE=1` minimizes the corpus afterwards. A run stops at its
first failure; to collect several distinct failures in one local run, pass
`OMNIEX_FUZZ_ARGS="-fork=1 -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1"`.
Symbolized stack traces need `llvm-symbolizer` on `PATH`; without it, resolve
the printed offsets with `addr2line -f -C -i -e fuzz/target/<triple>/release/<target>`.

The `Fuzz` workflow runs each target for 60 s on pull requests and pushes to
`main` that touch the library, the fixtures, or the fuzz crate; for 15 minutes
nightly, followed by corpus minimization; and for a chosen duration through
`workflow_dispatch`. The nightly toolchain and `cargo-fuzz` are pinned, the
corpus is cached per target, and crash, OOM, and timeout inputs are uploaded
as the `fuzz-artifacts-<target>` artifact when a run fails. Bump the nightly
date in both `scripts/fuzz.sh` and the workflow together.

### Turning a finding into a regression test

1. Reproduce it: `cargo +nightly-2026-12-01 fuzz run <target>
   fuzz/artifacts/<target>/<crash-file>` from `fuzz/`, or rerun the smoke test
   with the reported case and `OMNIEX_MUTATION_DUMP`.
2. Minimize it with `cargo fuzz tmin <target> <crash-file>` when it is large.
3. Add a test next to the extractor's other tests in `tests/` that builds the
   input with `Artifact::from_bytes` (inline bytes, or a small file under the
   extractor's fixture directory) and asserts the probe returns `Probe::No` or
   extraction returns an error. For `extract_by_type` inputs, strip the
   `<slug>\n` prefix first.
4. Fix the extractor, then confirm the smoke test and the fuzz target are
   clean on the input.

## Paired sample corpus

The `external-samples` CI job runs the paired corpus and the external sample
repositories. It clones the hashcat repository's `tools/2hashcat_tests`
directory at run time and runs `scripts/external-samples/run.py`. That directory
pairs KeePass KDBX v4 files with hashcat and John serializations, and GPG
OCB-AES private keys with hashcat serializations. The artifacts are not stored
in this repository.

See `scripts/external-samples/README.md` for the manifest format and the
available corpora.
