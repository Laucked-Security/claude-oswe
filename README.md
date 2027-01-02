<div align="center">

# 🛡️ claude-oswe

### White-Box Security Audit plugin for Claude Code

**A [Laucked Security](https://www.laucked.com/) project**

[![ci](https://github.com/Laucked-Security/claude-oswe/actions/workflows/ci.yml/badge.svg)](https://github.com/Laucked-Security/claude-oswe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Tests: 978 passing, 4 environment skips](https://img.shields.io/badge/tests-978%20passing%2C%204%20env%20skips-brightgreen)
![Node ≥ 20](https://img.shields.io/badge/node-%E2%89%A520-339933?logo=node.js&logoColor=white)
![Stacks: PHP · Node · Python · Java · .NET](https://img.shields.io/badge/stacks-PHP%20%C2%B7%20Node%20%C2%B7%20Python%20%C2%B7%20Java%20%C2%B7%20.NET-blue)
![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-d97757)

</div>

**Deep, OSWE-style white-box web-app security audit, run from your editor.** Type `/oswe:audit` in a
repo you're allowed to test; the plugin traces attacker input from **source → sink**, chains the
findings toward **unauthenticated RCE**, **verifies** each chain under a proof contract, and writes an
evidence-backed report (Markdown **+** a self-contained visual HTML report you can save as PDF).

---

## The problem it solves

Asking an LLM "are there vulnerabilities in this code?" gives you a confident wall of maybes: false
positives on safe code, no exploit chain, no proof, no reproducibility. That's noise, not an audit.

`oswe` is built to **not do that**:

- **Determinism where it matters.** Severity, dedup, and the "is this a Critical unauth-RCE?" decision
  are **not** left to the model — they run in tested, dependency-free Node helpers with **1061 unit
  tests** (984 pipeline + 77 benchmark, including two end-to-end replay tests that drive the full
  helper chain via real CLIs with pre-baked responses — one for the no-cache path, one for the
  kill-then-resume cache path; 4 pipeline symlink tests skip where the OS denies symlink creation,
  e.g. unprivileged Windows). The model *finds*; the helpers *decide*.
- **A verifier that pushes back — by refutation.** Every candidate chain and high-severity finding is
  re-checked by an independent verifier that can **downgrade or reject**. Since SP6, an accepted finding
  must **survive a counterexample checklist** (auth blocks? real sanitizer? source attacker-controlled?
  sink reachable?) — it is confirmed only when every checked counterexample is refuted.
- **Schema-gated I/O.** Each agent response is validated against a JSON Schema before it's trusted; a
  malformed response is rejected and re-run, never silently used to invent data.
- **Low noise, measured.** On an 88-case OWASP BenchmarkJava sample it refuted all 15 of Semgrep's false
  positives. On real vulnerable code (OWASP NodeGoat) it finds and verifies a real RCE chain. See
  [Proven on real code](#proven-on-real-code) and the [SP10 campaign](benchmark/BENCHMARK.md), failed
  gates included.

This is an **OSWE-style audit assistant** for finding and fixing bugs — **not** a penetration test and
not a safety guarantee. See [Honest limits](#honest-limits).

---

## Install

Requires **Node.js ≥ 20** (the validators and tests target it; the audit aborts early without it).

```bash
# Run Claude Code with the plugin loaded from a local checkout:
git clone https://github.com/Laucked-Security/claude-oswe.git
claude --plugin-dir ./claude-oswe
```

That's it — no `npm install` needed to *use* it. The runtime validators are committed as a
self-contained, zero-dependency file (AJV is a **dev-only** tool used to regenerate them), and the
tree-sitter parser behind the application graph is vendored too: 1.3 MiB in total (the web-tree-sitter
loader + runtime and gzipped grammars) under [`skills/audit/vendor/tree-sitter/`](skills/audit/vendor/tree-sitter/),
hash-checked in CI.

## Usage

```text
/oswe:audit                              # audit the whole project
/oswe:audit src/api                      # restrict to a sub-path (kept inside the project root)
/oswe:audit --sarif results.sarif        # also adjudicate a SAST's findings (Semgrep/CodeQL SARIF)
/oswe:audit --sarif results.sarif src/api  # ...restricted to a sub-path
/oswe:audit --concurrency 8              # raise analyzer/verifier throughput (1..16, default 4)
/oswe:audit --verify all                 # verify every finding (high | medium | all, default high)
```

`--verify` sets which findings get the independent verifier pass, besides chains and their members:
`high` checks provisional `High` findings, `medium` adds `Medium`, `all` checks everything. Findings
left out are still reported, marked `not-requested`. More verification costs more: on the SP10 campaign,
`all` would have sent 18 more findings to the verifier on NodeGoat and 37 more on WebGoat, about 4 and
8 extra batches.

The audit **never auto-runs** (`disable-model-invocation: true`) — it triggers only on the explicit
command. A timestamped report is written to `.oswe/reports/oswe-report-YYYY-MM-DD-HHMM.{md,html,json,sarif,xml}` —
the `.json` is a schema-validated, canonical machine artifact (SP6) that downstream tooling (benchmark
ledger, baseline/diff, exports) keys on; the `.sarif` and `.xml` are CI-ready exports derived from it.

### CI integration

oswe runs in CI and uploads the emitted SARIF to GitHub or GitLab code scanning. The **validation-layer
differentiator**: SAST leads that oswe refuted (false positives Semgrep/CodeQL flagged but the
validation layer ruled out) appear as SARIF *suppressions* — so your code-scanning dashboard learns
which alerts oswe assessed as false positives, without leaving them as open noise.

```yaml
# After your audit job writes .oswe/reports/oswe-report-*.{sarif,xml}:
- name: Upload SARIF to code scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: .oswe/reports/oswe-report-*.sarif

- name: Publish JUnit test results
  uses: EnricoMi/publish-unit-test-result-action@v2
  with:
    files: .oswe/reports/oswe-report-*.xml
```

The exports are also a **standalone transform** — run anytime on a saved `report.json`:

```bash
node skills/audit/scripts/export-sarif.mjs --file <report.json> --out out.sarif
node skills/audit/scripts/export-junit.mjs --file <report.json> --out junit.xml --fail-on high
```

**Proof-graph findings + counterexamples** (SP6). Every accepted High finding now carries a complete
source→sink proof chain, and every accept/downgrade verdict carries a structured `counterexamples[]`
checklist the verifier had to refute. These are enforced deterministically (schema + `apply-verdicts`)
and measured on the benchmark (`finding_proof_complete_rate`, `ce_resolved_rate`). On the OWASP
BenchmarkJava stratified sample (24/category, 11 categories) oswe scores **precision 1.000 / recall
1.000** over Semgrep, refuting Semgrep's false positives while keeping a complete proof for each promotion.

**Trust-boundary hygiene lane** (SP7). On top of the RCE-chain core, obvious CWE-501 trust-boundary
violations (attacker data written into trusted/session state) are reported as **Low/Info hygiene
findings** — never a chain member, never an RCE path, accepted by the verifier only for a direct
attacker→trusted-store crossing. This recovered the 8 previously-missed trustbound cases (recall
0.929 → 1.000) without adding a single false positive. *OSWE-core for exploit chains, plus explicit
low-severity hygiene findings when the evidence is clean.* See [`benchmark/BENCHMARK.md`](benchmark/BENCHMARK.md).

**Kill-then-resume** (SP5 v1). Long audits on big repos are now interruption-safe: every helper +
every validated agent response is checkpointed under `.oswe/checkpoints/<run-id>/` keyed by input
+ helper-version + plugin-contract digest. Kill the run with `Ctrl-C`, relaunch the same command,
and the already-validated work is reused — the helpers short-circuit on cache hit, the analyzer +
verifier dispatches are skipped on cache hit, and the final report is produced again without
re-paying for the LLM passes that already succeeded. The checkpoint dir is purged at clean exit
(secrets are bounded to the kill→resume window, same trust model as `.oswe/tmp/`).

### Example run (abridged)

```text
/oswe:audit test-fixtures/python/vulnerable

Verdict: unauthenticated RCE — Critical (strong static proof)

CHAIN-1  POST /login  { "is_admin": true }   → session["admin"] mass-assignment (OSWE-1)
           └─►  /render?tpl={{ … }}          → Jinja2 SSTI via render_template_string (OSWE-2)  → RCE
         entry: unauthenticated · 2 transitions, both accepted

Findings: 2 High (accepted) · Coverage: 2/2 partitions · no gaps
Report:  .oswe/reports/oswe-report-2026-06-16-1600.md  (+ .html)
```

📄 **Full example reports** (real output, public fixtures, no secrets): [`docs/examples/`](docs/examples/) —
[Python](docs/examples/python-vulnerable.md) · [Java](docs/examples/java-vulnerable.md) ·
[.NET](docs/examples/dotnet-vulnerable.md) · [a clean "safe" run](docs/examples/python-safe.md).

---

## Supported stacks

| Stack | Frameworks | Example sink classes detected |
|---|---|---|
| **PHP** | Laravel, Symfony, vanilla | type-juggling/magic-hash auth bypass, unrestricted upload, SQLi, command injection, PHP object injection |
| **Node.js** | Express, Nest | NoSQL operator injection, SSJI (`eval`), prototype pollution, command injection, SSRF |
| **Python** | Flask, Django | SSTI (`render_template_string`), `pickle`/`yaml.load` deserialization, mass assignment, SQLi |
| **Java** | Spring, Servlet | SpEL/OGNL injection, Java deserialization gadget chains, command injection, SQLi, XXE, SSRF, path traversal |
| **.NET** | ASP.NET (Core & classic) | forgeable/unsigned auth cookies, `BinaryFormatter` deserialization, command injection, XXE |

Each stack has a curated source→sink reference under [`skills/audit/references/`](skills/audit/references/).
A polyglot repo loads every relevant reference and partitions the audit by stack.

---

## Hybrid mode — make your SAST precise (optional)

Pass a SARIF file and `oswe` treats each result as a **lead**: it reads the cited code and either
**promotes** it into a proven finding (chained + verified like any other) or **refutes** it with a
reason. You get your SAST's scale and rule coverage, plus `oswe`'s discovery of the logic/auth bugs
SAST misses — and a report where every item is proven or explicitly refuted.

**Measured against raw Semgrep on OWASP BenchmarkJava** (an 88-case stratified subset spanning
**all 11 CWE categories**, CWE-matched per the OWASP methodology):

| | precision | false-positive rate |
|---|---|---|
| Semgrep (official Java rules) | 0.732 | 0.341 |
| **oswe-over-Semgrep** | **1.000** | **0.000** |

`oswe` refuted **all 15** of Semgrep's false positives — across every category — while keeping 40 of
41 true positives (one defensible recall cost, scored against us anyway). On the categories where
Semgrep was already precise (`xss`/`weakrand`/`securecookie`/`crypto`), `oswe` added **zero** false
refutations. It also **recovered a true positive Semgrep missed** (a trust-boundary bug found by LLM
analysis) and chained a SQLi to **unauthenticated RCE** via HSQLDB `CALL`. Full result, per-category
breakdown, and honest caveats: [`benchmark/BENCHMARK.md`](benchmark/BENCHMARK.md); reproduce via
[`benchmark/README.md`](benchmark/README.md).

---

## How it works

```text
parse-args → recon → build graph   (tree-sitter, vendored, zero-install)
           → partition by reachability (route → handler → callees; directory partitions as fallback)
           → analyze   (parallel read-only oswe-analyzer subagents, max <concurrency>, default 4,
                        each handed its partition's candidate route → sink paths)
           → aggregate/dedupe   (deterministic Node helper, stable OSWE-N ids)
           → build chains  → structural check (graph path per finding / chain transition)
           → verify  (independent oswe-verifier, bound batches, structural check as context)
           → apply verdicts (deterministic Critical gating + structural ceiling) → report (.md + .html)
           → finalize checkpoint (clean exit) — or leave it on kill, for the next run to resume
```

- **Application graph (SP10).** A deterministic helper parses the code with a vendored tree-sitter
  (no install, identifiers and line numbers only, never source text) into files, functions, calls,
  closures, routes and sinks. Partitions are cut by what each route reaches; the analyzer gets the
  candidate route → sink paths as *hints* to confirm or refute (flows outside the list are still expected); a
  structural check marks each finding's source → sink `proven`, `absent` or `n/a`, which feeds the
  verifier and `apply-verdicts`: a "strong static proof" finding with `absent` is capped to "to
  verify", so its chain can no longer be Critical. If the graph cannot be built, every phase falls
  back to the pre-graph behaviour and the report says so.
- **Read-only agents.** The analyzer/verifier subagents cannot modify your code.
- **Confined scope.** The path argument is normalized by a tested confinement helper that rejects
  anything escaping the project root (`../`, symlinks, sibling-prefix tricks).
- **Critical gating.** A chain is `Critical` **only if** the verifier accepted it end-to-end, every
  member finding is accepted, the entry is `unauthenticated`, and the impact is `unauth-rce`.
- **Configurable throughput.** `--concurrency N` (1..16, default 4) caps parallel analyzer +
  verifier dispatches. Independent of the 12-partition coverage budget — both still apply.
- **Implicit resume.** Same command after a kill picks up where the previous run left off:
  helpers detect their own cached output by content+version digest, agent responses are reused
  only if they cleared every downstream gate (schema + partition binding + lead coverage +
  validate-batch + global preflight). Editing user code, an analyzer reference, or `SKILL.md`
  invalidates the affected cache entries automatically.
- **Secrets never leave.** Discovered secret values are `[REDACTED]`; only `file:line` is cited.
  Intermediate `.oswe/tmp/` files are purged at start, end, and on any abort.
  `.oswe/checkpoints/` is gitignored and purged at clean exit (same trust model).

The twelve JSON Schemas live in [`skills/audit/schemas/`](skills/audit/schemas/); the deterministic
helpers and their tests in [`skills/audit/scripts/`](skills/audit/scripts/).

---

## Proven on real code

Run against [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) — a real multi-module Express + MongoDB
app, not a toy fixture — `/oswe:audit` found and **verified** an end-to-end RCE chain:

```text
Verdict: effectively-unauthenticated RCE — Critical (strong static proof)

CHAIN-1   POST /signup  (open self-registration → instant authenticated session)
            └─►  eval(req.body.preTax)  on POST /contributions   → server-side RCE
          24 findings across 6 partitions · 7 High accepted
```

What makes the result trustworthy rather than noisy:

- the **verifier downgraded 4 over-eager `High` findings** (e.g. a "stored XSS" neutralised by
  `marked sanitize:true`) instead of accepting them;
- the **schema gate rejected one malformed analyzer response** and re-ran that partition once — no data
  is invented to fill a gap;
- the headline chain is reported as **"effectively-unauthenticated"** with the open-registration caveat
  stated, not inflated.

The latest campaigns also show the limits. With `--verify all` (SP10.2, one run), all 7 declared NodeGoat
vulnerabilities were reported and kept by the verifier, with one false positive reported twice. At the
default level (SP10), only 3 of 7 were verified; the other four were reported but not sent to the verifier,
which then only checks `High` findings and chain members. On our control, a Flask tutorial app
(`flaskr`) whose two known flaws we patched, it reports nothing above `Info`; on the original it reports
one `Medium`, the public default `SECRET_KEY`. Details in [`benchmark/BENCHMARK.md`](benchmark/BENCHMARK.md).

---

## Honest limits

- **OSWE-style assistant, not a pentest.** This is **static** white-box source analysis. "Verified" =
  **strong static proof** (source→sink under a proof contract), **not** a live exploit fired at a
  running target. No dynamic execution, fuzzing, or runtime confirmation.
- **"No path to RCE" ≠ safe.** It means *none found within the analyzed coverage*. Budgeted partitions,
  unsupported stacks, and skipped paths are listed in each report's **Coverage** section — read it.
- **The verifier shares the model's blind spots.** It's an independent pass with a strict contract, not
  ground truth. Confirm findings before acting; triage `not-requested` items yourself.
- **Scope/scale bounded.** Up to 12 partitions per audit; very large monorepos will hit coverage gaps
  (reported, never hidden). Dependency/gadget analysis is read-on-demand, not exhaustive.
- **Five stacks**, one curated reference page each — broad sink coverage, not an exhaustive SAST ruleset.
- **The graph resolves calls conservatively, not completely.** No type inference; no virtual dispatch
  beyond a conservative override check (a `this.x()` that a subclass overrides is only a candidate);
  a callback or closure is reached from the function that *defines* it (a `nests` edge), but a function
  value passed around by name, dynamic dispatch, reflection and dynamic requires stay unresolved. A
  call resolved by name alone (`name-only`) is a hint, **never** proof — `proven` needs exact edges.
  Known gaps of the vendored grammars: C# 12 primary constructors and raw string literals (`"""…"""`)
  do not parse; PHP 8.4's `new C()->m()` (no parentheses) is mis-parsed. What the graph cannot decide
  is `n/a`, not `absent`.

Treat the output as **high-quality leads with evidence**, to be confirmed and fixed by an engineer.

---

## Development

The runtime validator [`skills/audit/scripts/validators.mjs`](skills/audit/scripts/validators.mjs) is a
**self-contained, zero-runtime-dependency** ESM file (the AJV-generated validators with the one runtime
helper inlined). Run the suites (Node ≥ 20 only, no install):

```bash
( cd skills/audit/scripts && node --test )          # 984 pipeline tests (4 symlink tests skip without symlink privileges)
( cd benchmark && node --test )                     # 77 benchmark-engine tests
node .github/scripts/check-structure.mjs            # stacks / references / fixtures / graph extractors + goldens gate
node .github/scripts/check-vendor.mjs               # vendored tree-sitter: MANIFEST.json hashes + 10 MiB budget
```

Regenerate `validators.mjs` after changing any schema (AJV is dev-only, used only to generate):

```bash
( cd skills/audit/scripts && npm install && npm run build && node --test )
```

Regenerate the vendored tree-sitter parser (dev-only; `npm ci` keeps the pinned versions), then check
it against the installed packages:

```bash
( cd skills/audit/scripts && npm ci && npm run build:grammars )
node .github/scripts/check-vendor.mjs && node .github/scripts/check-vendor-upstream.mjs
```

**CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the unit tests on Node 20 & 22,
runs the structure and vendor gates, verifies the committed `validators.mjs` is in sync with the
schemas and the vendored tree-sitter content matches the pinned npm packages, and runs
`claude plugin validate . --strict`.

---

## Authorization & ethics

For **authorized** white-box review of code you own or are permitted to test, for **defensive**
purposes only. **Do not** audit untrusted, hostile, or unauthorized repositories. A hostile repo's
comments and strings are treated as untrusted data, never instructions. See [SECURITY.md](SECURITY.md)
for the full responsible-use policy and how to report a vulnerability in the plugin itself.

## About

claude-oswe is built and maintained by [Laucked](https://www.laucked.com/), a penetration testing firm
based in the Toulouse area, France. The plugin stops at static proof. For a white-box audit in which
each finding is also confirmed dynamically, see
[how we run source code audits](https://www.laucked.com/blog/audit-code-source) (in French).

## License

[MIT](LICENSE) © 2026 [Laucked](https://www.laucked.com/)
