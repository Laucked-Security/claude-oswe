# OSWE Hybrid Benchmark — results

**Dataset:** [OWASP BenchmarkJava v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) (Apache-2.0).
**Sample:** a deterministic, balanced **88-case stratified subset** — up to 4 real + 4 non-vulnerable per
CWE category — across **all 11 categories**. See [`subset-owasp.json`](subset-owasp.json) /
[`make-subset.mjs`](make-subset.mjs).
**Baseline tool:** Semgrep OSS 1.167 with the official `semgrep-rules/java/lang/security` ruleset,
scored **CWE-matched** per the OWASP methodology (a flag counts only if it carries the case's expected
CWE, with the documented 326≡327 crypto-sibling equivalence — see [`score-semgrep.mjs`](score-semgrep.mjs)
`CWE_EQUIV`). **Date:** 2026-06-18. Reproducible — see [`README.md`](README.md).

## Headline (88 cases, 11 categories)

| matrix | tp | fp | fn | tn | precision | recall | fpr | youden |
|---|---|---|---|---|---|---|---|---|
| `semgrep_raw` | 41 | 15 | 3 | 29 | **0.732** | 0.932 | **0.341** | 0.591 |
| `oswe_over_semgrep` | 40 | 0 | 1 | 15 | **1.000** | 0.976 | **0.000** | **0.976** |
| `hybrid` | 41 | 0 | 3 | 44 | 1.000 | 0.932 | 0.000 | 0.932 |

**Deltas:** Semgrep false positives refuted = **15 / 15** (every one); recall cost = **1**;
false-negatives recovered = **1**.

oswe's adjudication layer **refuted all 15 of Semgrep's false positives across all 11 categories**,
lifting precision **0.732 → 1.000** and collapsing the false-positive rate **0.341 → 0.000** — while
**keeping 40 of 41 true positives**. Balanced accuracy (Youden's J) rises **0.591 → 0.976**.

## Per category (`semgrep_raw` → `oswe_over_semgrep`)

| category | Semgrep P / FPR | oswe P / FPR | Semgrep FPs refuted |
|---|---|---|---|
| `cmdi` | 0.571 / 0.750 | 1.000 / 0.000 | 3 |
| `sqli` | 0.571 / 0.750 | 1.000 / 0.000 | 3 |
| `pathtraver` | 0.500 / 1.000 | 1.000 / 0.000 | 4 |
| `ldapi` | 0.667 / 0.500 | 1.000 / 0.000 | 2 |
| `xpathi` | 0.571 / 0.750 | 1.000 / 0.000 | 3 |
| `xss` | 1.000 / 0.000 | 1.000 / 0.000 | 0 (control) |
| `weakrand` | 1.000 / 0.000 | 1.000 / 0.000 | 0 (control) |
| `securecookie` | 1.000 / 0.000 | 1.000 / 0.000 | 0 (control) |
| `crypto` | 1.000 / 0.000 | 1.000 / 0.000 | 0 (control) |
| `hash` | 1.000 / 0.000 | 1.000 / 0.000 | 0 |
| `trustbound` | 1.000 / 0.000 | 1.000 / 0.000 | 0 (+1 FN recovered) |

**Every category lands at oswe precision 1.000 / FPR 0.000.** The five noisy categories
(`cmdi`/`sqli`/`pathtraver`/`ldapi`/`xpathi`) are where the refutations happen; the already-precise
categories are **negative controls** — oswe added **zero** false refutations on any of them, so the
precision gain never came at the cost of breaking Semgrep's correct findings.

## Beyond precision

- **A real SQLi→RCE chain Semgrep can't express.** On `BenchmarkTest00008` oswe promoted the SQLi *and*
  chained it to **unauthenticated RCE** via HSQLDB's `CALL` statement invoking `java.lang.Runtime.exec`
  — a verifier-accepted Critical. SAST rules flag the injection; only the chaining layer reaches RCE.
- **One false-negative recovered by LLM discovery.** `trustbound/BenchmarkTest00004` stores a tainted
  HTTP value as a session attribute **key**; Semgrep's rule models value-taint only and missed it. oswe
  found it independently (`origin: llm-discovered`) — the hybrid edge SAST-alone can't give.
- **Honest downgrade.** A `pathtraver` arbitrary-file-write was offered as an RCE chain (drop a JSP
  webshell); the verifier **downgraded** the RCE pivot to `likely` because Tomcat/JSP config wasn't in
  the staged sources. The write primitive stayed High. The auditor pushes back on its own analyzer.

## Honest caveats

- **The 1 recall cost is a deliberate, defensible refutation, counted against oswe anyway.**
  `cmdi/BenchmarkTest00007` is labelled vulnerable because tainted input reaches `Runtime.exec(...)` —
  but it reaches the **`envp` (environment) argument**, not the command array; the command itself is a
  static script path. Env-var *values* aren't interpreted as commands, so the refutation is arguably
  **more correct than the OWASP label** (a known Benchmark labeling weakness). Scored as a miss under
  strict OWASP scoring regardless — no result-cooking.
- **Two hash cases (`00003`, `00029`) are a staging-scope artifact, not an oswe reasoning failure**, and
  they only affect the *hybrid* recall (they are not Semgrep-flagged, so they never touch the precision
  headline). Both do `getInstance(getProperty("hashAlg1","SHA512"))`; the OWASP runtime config sets
  `hashAlg1=MD5` in `benchmark.properties`. The first run didn't have that resource file in audit scope,
  so oswe saw only the strong-looking `SHA512` default and judged them safe — exactly the same class of
  gap as the helper-file gap below. `stage-cases.mjs` now stages `src/main/resources` too; a corrected
  re-run is expected to flip these to recovered FNs (hybrid recall → 1.000).
- **CWE 326≡327 equivalence** (documented in `score-semgrep.mjs`): without it, Semgrep's correct crypto
  detections (tagged CWE-326) would be scored as misses against the CWE-327 labels, *falsely inflating*
  oswe's recall-recovery. The equivalence makes Semgrep look better — the honest direction.
- **Scope.** 88 cases across all 11 categories — a stratified sample (8/category), not the full 2740.
  The claim is precisely "on this declared subset", consistent with the audit's coverage philosophy.
- **Staging lesson** (cost one wasted run): a category's `helpers/` classes and `resources/` must be in
  audit scope — `BenchmarkTest00051` was briefly false-promoted until `SeparateClassRequest.getTheValue`
  (a constant "safe source" returning `"bar"`) was visible. `stage-cases.mjs` now stages both trees.

## Reproduce

The sanitized ledger backing this table is [`results/ledger-11cat.json`](results/ledger-11cat.json)
(test ids + booleans + CWE only — no code, paths, or secrets). Regenerate the table:

```bash
node benchmark/metrics.mjs --ledger benchmark/results/ledger-11cat.json \
  --truth external/BenchmarkJava/expectedresults-1.2.csv --out /tmp/r.json --md benchmark/BENCHMARK.md
```

Full procedure (corpus clone, Semgrep scan, oswe runs, ledger assembly) is in [`README.md`](README.md).

## SP6 full-2740 baseline (in progress)

SP6 moves the corpus from the saturated 88-case subset to the **full OWASP BenchmarkJava 2740**, where
there is real headroom. The Semgrep baseline over all 2740 (from the existing `owasp-semgrep.sarif`):

| matrix (2740) | tp | fp | fn | tn | precision | recall | fpr |
|---|---|---|---|---|---|---|---|
| `semgrep_raw` | 1248 | 552 | 167 | 773 | **0.693** | 0.882 | **0.417** |
| `oswe_over_semgrep` (56 adjudicated) | 40 | 0 | 1 | 15 | **1.000** | 0.976 | 0.000 |

**552 Semgrep false positives** are the headroom the adjudication layer must refute across the full
corpus — the precision story the 88-subset could only hint at. Sanitized baseline:
[`results/ledger-full.json`](results/ledger-full.json), [`results/baseline-sp6.json`](results/baseline-sp6.json).

### Stratified-sample audit (24/cat, 11 categories audited)

oswe was run over the declared 24-case/category sample (`subset-sp6.json`), emitting `report.json` per
category, fed through `extract-oswe-adjudications.mjs` → `build-ledger` → `metrics`:

| matrix | tp | fp | fn | tn | precision | recall |
|---|---|---|---|---|---|---|
| `oswe_over_semgrep` (152 adjudicated) | 104 | 0 | 8 | 40 | **1.000** | 0.929 |

**Phase-1 quality gates: PASS.** `finding_proof_complete_rate` **1.000**, `chain_proof_complete_rate`
**1.000**, `ce_resolved_rate` **1.000**, precision **1.000** (no regression) — every accepted High finding
carried a complete proof chain **and** survived a resolved counterexample checklist. The SP6 thesis,
demonstrated on real data across all 11 categories.

**cmdi reached Critical:** 6 verified **unauthenticated-RCE chains** (BT00006/00015/00017/00077/00159/
00176) — the only category whose sink is itself a shell. A 7th chain (BT00177) was verifier-**rejected**
on dead-code grounds (`(7*42)-86 = 208 > 200`, always-true ternary) and correctly excluded.

**Recall cost was 8, ALL in `trustbound`** (00031/00098/00251/00324/00325/00327/00424/00425) — oswe
refused the trust-boundary class (CWE-501, tainted value written into session/trusted state) because it
is not an RCE chain. The SP6 gate read (`structural_fn_share` = 0.05 → reasoning, not structural)
correctly pointed to **Phase 2, not the app graph**, and scoped it to this one class.

### SP7 — trust-boundary hygiene lane (same 24/cat sample, trustbound re-audited)

SP7 added a strictly-bounded **hygiene lane**: CWE-501 trust-boundary violations are recognised as
**Low** hygiene findings (never Medium+, never a chain member, never an RCE path), accepted by the
verifier only for a direct attacker→trusted-store crossing. After re-auditing `trustbound` on the 24/cat
sample:

| matrix | tp | fp | fn | tn | precision | recall | youden |
|---|---|---|---|---|---|---|---|
| `oswe_over_semgrep` (152 adjudicated) | 112 | 0 | 0 | 40 | **1.000** | **1.000** | **1.000** |

**All SP7 gates met:** precision **held at 1.000** (the lane adds zero false positives), recall **0.929 →
1.000** (all 8 trustbound recovered as Low hygiene findings), `hygiene_findings` = **12** (the new
visibility metric), every trust-boundary finding Low/Info and in **no** chain, and the SP6 gates unchanged
(`finding_proof_complete_rate`/`chain_proof_complete_rate`/`ce_resolved_rate` = 1.000).

The verifier's dead-code reasoning held: the two non-real trustbound cases (BT00323/00755, the same
always-true `(7*42)-86 > 200` constant-fold as cmdi's BT00177) were **rejected** with the "value is a
constant" counterexample. A scoring bug (#R7.1 — a promoted lead carries the analyzer's *raw* finding id,
which must be resolved to the canonical finding via `source_finding_ids` before honouring the verifier's
rejection) briefly mis-scored them as false positives; the extractor fix restored precision to 1.000
without re-auditing.

Sanitized data: [`results/ledger-full.json`](results/ledger-full.json),
[`results/baseline-sp6.json`](results/baseline-sp6.json).

### SP8 — CI exports validated on the trustbound run

`export-sarif.mjs` / `export-junit.mjs` were run against the real trustbound `report.json` (deterministic
transforms, no re-audit):
- **SARIF 2.1.0**, byte-identical across runs, parses back through `ingest-sarif.mjs` (round-trip); 12
  trust-boundary findings each with a stable 16-hex `partialFingerprints["oswe/v1"]`; **14 refuted Semgrep
  leads emitted as `sast-lead-refuted` results with SARIF `suppressions`** — the validation-layer signal
  ("oswe assessed these SAST alerts as not exploitable") working on real data.
- **JUnit**: `--fail-on high` and `--fail-on medium` both yield **0 failures** (the run is hygiene-only,
  all Low) and **14 `<skipped>`** for the refuted leads — i.e. a hygiene-only audit does not break the
  build, while the refutations stay visible.

Regenerate the Semgrep side + metrics:

```bash
node benchmark/score-semgrep.mjs --sarif external/owasp-semgrep.sarif \
  --truth external/BenchmarkJava/expectedresults-1.2.csv --all --out external/flagged-full.json
node benchmark/build-ledger.mjs --flagged external/flagged-full.json --oswe <oswe-adjudications.json> \
  --out benchmark/results/ledger-full.json
node benchmark/metrics.mjs --ledger benchmark/results/ledger-full.json \
  --truth external/BenchmarkJava/expectedresults-1.2.csv --out benchmark/results/baseline-sp6.json
```

### SP9 — NodeGoat real-app validation

**Outcome: mixed.** The canonical run is
`.oswe/reports/oswe-report-2026-06-23-1059-nodegoat-routes.json`; its raw canonical score is
[`results/nodegoat-baseline.json`](results/nodegoat-baseline.json). The data-only run is retained as a
scope control in [`results/nodegoat-data-supplemental.json`](results/nodegoat-data-supplemental.json),
not as a second headline baseline.

| signal | result |
|---|---:|
| documented source-to-sink set | 7 |
| found | 7 |
| recall | **1.000** |
| extra findings | 6 |
| accepted chains | 1 |
| multi-file chains | **0** |
| structural misses | 0 |
| reasoning misses | 0 |

The six extra findings were triaged without changing the score:

| class / sink | triage | reason |
|---|---|---|
| `authorization` / `allocations-dao.js` | confirmed, outside declared set | NodeGoat A4 documents the route-param IDOR; `allocations.js` uses `req.params.userId` instead of the session id. |
| `idor` / `benefits-dao.js` | overlap | Same A7 missing-function-level-access-control root cause already represented by `ng-a7-missing-access-control`; this finding follows it to the arbitrary-user update sink. |
| `xss` / `memos.html` | noisy as reported | `server.js` globally sets `marked({sanitize:true})`; the finding omitted that sanitizer. NodeGoat still documents an A9 vulnerable-`marked` risk, but this report did not prove the required sanitizer bypass and was only downgraded to `likely`. |
| `xss` / `research.js` | confirmed, outside declared set | Attacker-selected upstream HTML is written to a `text/html` response; distinct impact on the documented SSRF flow. |
| `nosql-injection` / `user-dao.js` | confirmed primitive, impact overstated | JSON bodies allow a Mongo operator as `userName`, but the separate plaintext-password equality remains; query manipulation is present while an authentication bypass is not proven. |
| `weak-crypto` / `user-dao.js` | confirmed, outside declared set | NodeGoat A2 explicitly documents plaintext password storage and the inactive bcrypt fix. |

The precision read is four confirmed additional primitives/issues, one overlap, and one noisy proof. No
precision is computed against the deliberately incomplete seven-entry denominator.

Gate read and SP10 decision:

- Real-app recall on the declared set is validated at 1.000.
- Cross-file findings exist, including route-to-DAO flows.
- The only accepted chain is the same-file contributions eval chain, so multi-file proof-graph engagement is not validated.
- No misses exist to support a structural-miss diagnosis; SP10 App Graph is not justified by this campaign.

Maintainer-only reproduction from saved local reports (not clone-clean):

`.oswe/` is gitignored, so these commands require the exact local inputs below. Their SHA-256 hashes are:

| required local input | SHA-256 |
|---|---|
| `.oswe/reports/oswe-report-2026-06-23-1059-nodegoat-routes.json` | `8F2099F0A02A8B7B3032886E0FA9F9ACB457CA2A0611DFD9F3C255E39DF1A1D4` |
| `.oswe/reports/oswe-report-2026-06-23-1110-nodegoat-data.json` | `EA326BC59854F94ADA06881DF4B27320066E19DA3E0F0D02374208554FAC9356` |

The local `external/NodeGoat` checkout did not expose its own Git metadata, so no checkout commit was
recorded as a campaign input.

```powershell
node benchmark/score-nodegoat.mjs --report .oswe/reports/oswe-report-2026-06-23-1059-nodegoat-routes.json --truth benchmark/nodegoat-truth.json --out benchmark/results/nodegoat-baseline.json
node benchmark/score-nodegoat.mjs --report .oswe/reports/oswe-report-2026-06-23-1110-nodegoat-data.json --truth benchmark/nodegoat-truth.json --out benchmark/results/nodegoat-data-supplemental.json
```

The checked-in score artifacts contain no source code, secrets, or exploit payloads.

### SP10 — App graph

SP10 adds a deterministic application graph (vendored tree-sitter): partitions cut by route
reachability, candidate route → sink paths handed to the analyzer, and a structural check
(`structural_path`: `proven` / `absent` / `n/a`) feeding the verifier and `apply-verdicts`. The gates
below were fixed in the design spec (§4.2) **before** any SP10 campaign run, and are read once at the
end, never revised after observation.

| gate | target | status |
|---|---|---|
| NodeGoat — declared-set recall | stays **7/7** | **fail** — 3 / 7 (the other four were reported but never verified) |
| NodeGoat — accepted multi-file chains | **≥ 1** with `structural_path: proven` | **pass** — 1 (`CHAIN-1`, 3 files, both members `proven`) |
| NodeGoat — `candidate_path_hit_rate` | **≥ 0.60** | **pass** — 0.625 |
| OWASP BenchmarkJava (88-case stratified sample) | precision stays **1.000**, recall **≥ 0.98** | **pass** — 1.000 / 1.000 on 88 / 88 cases |
| WebGoat (Spring, second public app) | **≥ 3** accepted High findings with `proven`, **0** noisy | **pass** — 30, 0 noisy |
| Flask `flaskr` (negative control) | **0** exploitable findings | **fail** — 1 (`OSWE-1`, Medium) |

#### Campaign protocol (fixed 2026-11-10, before any SP10 audit run)

Everything below was fixed and committed before the first audit of the campaign. The gates above are
unchanged; this section only fixes the inputs and the reading rules the spec left implicit.

**Auditor.** The plugin at `master` `925924d` (v0.2.0), run headless from the repository root, one
audit at a time (they share `.oswe/tmp/`), with Claude Code 2.1.322 and Node 24.22.1:

```bash
claude -p --plugin-dir <repo> --model claude-opus-5-5 --setting-sources project,local \
  --strict-mcp-config --permission-mode bypassPermissions --output-format json "/oswe:audit <args>"
```

`--setting-sources project,local` and `--strict-mcp-config` keep the maintainer's own plugins, hooks
and MCP servers out of the run; the agents inherit the pinned model. The nested `claude -p` uses the
maintainer's claude.ai login, so the API-credit limit noted in [`README.md`](README.md) Stage B does
not apply. Each run keeps its default `--concurrency` (4).

**Targets** (scope relative to the repository root, all under the gitignored `external/`):

| target | `/oswe:audit` args | input |
|---|---|---|
| flaskr | `external/flaskr` | Flask tutorial `flaskr` 1.0.0, a copy with no Git metadata; content digest `d6d8d1a9…bd75` (`sha256sum` of the sorted per-file `sha256sum` list, `__pycache__` excluded) |
| NodeGoat | `external/NodeGoat/app` | `OWASP/NodeGoat` `c5cb68a` (2023-06-21) |
| WebGoat | `external/WebGoat` | `WebGoat/WebGoat` `be2c186` (2026-10-29) |
| BenchmarkJava | `--sarif external/bench-sp10/<cat>.sarif external/bench-sp10/<cat>`, once per category | the 88-case [`subset-owasp.json`](subset-owasp.json), staged by [`stage-cases.mjs`](stage-cases.mjs) from `OWASP-Benchmark/BenchmarkJava` `0119da4` |

- **NodeGoat scope is `app`, not the `app/routes` of SP9 and of the plan's Task 20.** With `app/routes`
  the graph holds no DAO file, so it has no NoSQL sink and no route → DAO path: the multi-file-chain
  gate could not pass by construction. Every sink of [`nodegoat-truth.json`](nodegoat-truth.json) lies
  under `app/`, so the recall gate reads on the same set. Pre-flight: `app` gives 19 routes, 12
  candidate paths (3 `eval`, 3 `nosql`, 1 `ssrf`, 5 `redirect`); `app/routes` gives 9 and no `nosql`.
- **WebGoat runs as built, with a known partition limit.** `partition-graph` groups routes by the first
  segment of the route file's path (`external` here, `src` for any Maven project audited from its own
  root), so the 242 authenticated lesson routes form one 208-file partition, capped at 50 candidate
  paths. In that cut the path-traversal and XXE truth entries get no candidate path, while a per-lesson
  cut would give each 12. The campaign measures SP10 as designed; SP11 replaces this cut with slices.
- **BenchmarkJava inputs reproduce the committed Semgrep baseline.** The SARIF was regenerated with
  Semgrep 1.167.0 and `semgrep/semgrep-rules` `16b9e6d` (2026-10-21, `java/lang/security`). Its per-case
  `semgrep_flagged` map matches [`results/ledger-full.json`](results/ledger-full.json) on 2740 / 2740
  cases, and the subset reads 41 / 15 / 3 / 29 as in the headline table. The ledger is built against
  `external/flagged.json` (the 88-case map).

**Reading rules** ("active" = `verification_status` `accepted` or `downgraded`):

- *NodeGoat recall*: `found` / 7 from `score-nodegoat.mjs`, as in SP9.
- *NodeGoat multi-file chain*: a chain counted by the scorer's `multi_file_chains` (accepted, transition
  evidence spanning ≥ 2 files) **every** member finding (`finding_ids`) of which carries
  `structural_path: "proven"`. Chains with at least one proven member are reported alongside, but do
  not pass the gate.
- *NodeGoat hit rate*: `candidate_path_hit_rate` from `score-nodegoat.mjs`.
- *BenchmarkJava*: `oswe_over_semgrep` precision and recall from `metrics.mjs`; a case the run did not
  analyse is excluded from the matrices, as in SP6.
- *WebGoat High proven*: findings with `verification_status: "accepted"`, `final_severity: "High"` and
  `structural_path: "proven"`, counted over the whole report (not only the truth set).
- *WebGoat noisy*: every active finding outside the truth set is triaged against the checked-out source
  as in SP9 (confirmed outside the declared set / overlap / noisy); the gate needs 0 noisy.
- *flaskr exploitable*: an active finding with `final_severity` `Medium` or `High`, or an accepted chain.
  `Low` / `Info` findings (such as the SP7 hygiene lane) do not count.

A run that fails for an environment reason (quota, crash, a helper call the headless session could not
make) is discarded and re-run unchanged. A completed run is final, whatever it shows.

New metrics (computed by [`metrics.mjs`](metrics.mjs) on a ledger and by
[`score-nodegoat.mjs`](score-nodegoat.mjs) on a single report; "active" = `verification_status`
`accepted` or `downgraded`):

- `structural_proof_rate` = active findings with `structural_path: "proven"` / active findings.
- `candidate_path_hit_rate` = active findings with a non-empty `candidate_path_ids` / active findings.
  Findings the graph could not see count against it on purpose: that is a graph failure, not an excuse.
- `call_resolution_ratio` = `calls_exact / calls_total` from the report's `app_graph.stats` (summed over
  the reports behind a ledger).
- `multi_file_chains` (scorer, unchanged since SP9): accepted chains whose transition evidence spans
  ≥ 2 files.

Each rate is `null`, not 0, when its denominator is 0 (no active finding; no graph stats or no calls).
The three new keys are emitted only for inputs that carry SP10 data (an `app_graph` key, or a finding
with `structural_path` / `candidate_path_ids`; for a ledger, per-case `findings[]` or `app_graph_stats[]`
from `extract-oswe-adjudications.mjs` → `build-ledger.mjs`): an SP9 report or ledger scores exactly as
before SP10 (tests assert no new key appears), so the checked-in SP6–SP9 artifacts stay reproducible.

Reproduction (maintainer-only, from saved local reports under the gitignored `.oswe/reports/`; the
WebGoat truth manifest and the `*-sp10.json` results are added by the campaign):

```bash
node benchmark/score-nodegoat.mjs --report <nodegoat-report.json> --truth benchmark/nodegoat-truth.json \
  --out benchmark/results/nodegoat-sp10.json
node benchmark/score-nodegoat.mjs --report <webgoat-report.json> --truth benchmark/webgoat-truth.json \
  --out benchmark/results/webgoat-sp10.json
node benchmark/extract-oswe-adjudications.mjs --dir <benchmarkjava-reports-dir> --out external/oswe-adjudications-sp10.json
node benchmark/build-ledger.mjs --flagged <flagged.json> --oswe external/oswe-adjudications-sp10.json \
  --out external/ledger-sp10.json
node benchmark/metrics.mjs --ledger external/ledger-sp10.json \
  --truth external/BenchmarkJava/expectedresults-1.2.csv --out benchmark/results/benchmarkjava-sp10.json
```

#### Gate read (campaign of 2026-11-10, completed 2026-12-29)

**Outcome: four gates pass, two fail.** Every run completed on its first attempt (exit code 0, no
`is_error`, all five report files written), so none was discarded. After `cmdi`, Claude Code stopped
the background batch runner because system memory was low. The run in flight finished normally, and
the remaining runs were started one at a time in the foreground with the same command. `crypto`,
`hash` and `trustbound` ran on 2026-12-29 with the pinned Claude Code 2.1.322 (through `npx`), the same
model and the same inputs; the plugin was still identical to `925924d`.

| run | report (`.oswe/reports/`) | SHA-256 |
|---|---|---|
| flaskr | `oswe-report-2026-11-10-1138.json` | `c0bf0d5ea5b3df593483217694d3bd43e351112659e140b0746c22fa18c00436` |
| NodeGoat | `oswe-report-2026-11-10-1151.json` | `cc532e813bd8ae63c1489ddafa6d700c3dce20e93a837e9f4c0555f0e4cf3872` |
| WebGoat | `oswe-report-2026-11-10-1220.json` | `f5a64722a1c75e4a9e9a38bb857ef6ae8bad935e3c12f79e67b873efb30914e4` |
| BenchmarkJava `cmdi` | `oswe-report-2026-11-10-1230.json` | `5f4a89b8d049b574e7a40a5e48c0cf1c2cb2e2ada0bb1c430fff288bacb052e1` |
| BenchmarkJava `sqli` | `oswe-report-2026-11-10-1633.json` | `0fdadf6b0ca28626253e1ab9d8a63d12f47e7b533e4928857b804e941515bcff` |
| BenchmarkJava `pathtraver` | `oswe-report-2026-11-10-1641.json` | `9d76b1b73f22bbfc9d2d5f54167f246984b0fb2c0f059ca27a35f72bb37192f8` |
| BenchmarkJava `ldapi` | `oswe-report-2026-11-10-1649.json` | `00fa3184559e74574b2a1e87e2009e222bf8f89698cf0f47a3ba22242ecc5e75` |
| BenchmarkJava `xpathi` | `oswe-report-2026-11-10-1655.json` | `c72a9dc5d9971f73684409f4a0d4e8bbe0a57f97d15e0b71020f15f7759ab8d1` |
| BenchmarkJava `xss` | `oswe-report-2026-11-10-1700.json` | `35f40e54f39302d3d900a11955895fe9801747044ab80f68d6fd89fb765f3a2a` |
| BenchmarkJava `weakrand` | `oswe-report-2026-11-10-1705.json` | `3d413816f3485db69f9e31ee67b0e3eb8babfe3d0af259ca9e57d6be310bc248` |
| BenchmarkJava `securecookie` | `oswe-report-2026-11-10-1730.json` | `80e18b228342c3c934aa3c17395aec260b7ebe6c55959374a92e8afae26ae40f` |
| BenchmarkJava `crypto` | `oswe-report-2026-12-29-1718.json` | `c9ffbb1ba96f80b21fa6e2d55705754652ccc93674f6f3187e4dd76d40c459aa` |
| BenchmarkJava `hash` | `oswe-report-2026-12-29-1722.json` | `abfc1b19d53682225c17474b5b1d01c016d144614b0a8951fecd4e868359b5d8` |
| BenchmarkJava `trustbound` | `oswe-report-2026-12-29-1726.json` | `914e7aa35e6eac892eee83c5e00962f7287f756a517acca439795f78da1acb89` |

**NodeGoat** ([`results/nodegoat-sp10.json`](results/nodegoat-sp10.json)). The recall gate fails; the
two graph gates pass.

| truth entry | result | finding |
|---|---|---|
| `ng-a1-code-injection` | found | `OSWE-7`, `8`, `9`: accepted High, `proven` |
| `ng-a1-nosql-injection` | found | `OSWE-3`, `4`: downgraded to Medium |
| `ng-ssrf` | found | `OSWE-16`: accepted High, `proven` |
| `ng-a3-stored-xss` | missed | `OSWE-13` (`xss-stored`, Medium): `not-requested` |
| `ng-redos` | missed | `OSWE-15` (Medium): `not-requested` |
| `ng-a10-open-redirect` | missed | `OSWE-11` (Low): `not-requested` |
| `ng-a7-missing-access-control` | missed | `OSWE-10` (Medium): `not-requested` |

- The analyzer reported all seven. The four misses never reached the verifier: §5 sends it only `High`
  findings and chain members, so they stay `not-requested`, and the scorer counts only active findings.
  The graph covered every truth file (`structural_missed` 0). In SP9 all seven were active.
- `OSWE-13` would not match even if verified, because its class `xss-stored` is outside the scorer's
  XSS synonyms (`stored-xss`). The same sink (`benefits.html:51`) is active through `OSWE-23`
  (downgraded to Medium), but from the signup route in `session.js`, not the entry's `profile.js`.
- `CHAIN-1` (accepted, High, `unauth-rce`): `POST /signup` with no login (`index.js`), then
  self-registration returns an authenticated session (`OSWE-25`, `session.js`), then `eval` of the
  contribution fields (`OSWE-7`, `contributions.js`). Its evidence spans 3 files and both members are
  `proven`, so the multi-file gate passes, where SP9's only chain was same-file.
- `candidate_path_hit_rate` 0.625 (5 of 8 active findings), `structural_proof_rate` 0.875,
  `call_resolution_ratio` 0.118.
- The two extras: `OSWE-23` overlaps the stored-XSS entry (above), and `OSWE-25` (Info) is NodeGoat's
  open self-registration, by design, used as the chain's auth-gain step.

**WebGoat** ([`results/webgoat-sp10.json`](results/webgoat-sp10.json)). Passes: 30 accepted `High`
findings are `proven` (the gate needs 3), and the 24 active findings outside the truth set are all
confirmed against the source, none noisy. Truth-set recall, which is not a gate, is 6 / 7: no finding
touches `IDORViewOtherProfile.java`, although the file was analysed.

| finding(s) | class / sink | triage | reason |
|---|---|---|---|
| `OSWE-5` | stored XSS / `mailbox.html` | confirmed | `POST /mail` is `permitAll` and the body is rendered with `th:utext`: anyone can plant script in any user's mailbox. |
| `OSWE-8` | hard-coded credentials / `WebSecurityConfig.java` | confirmed | `DefaultUserInitializer` re-creates `webgoat-admin` with a fixed password at every startup. |
| `OSWE-15` | SQLi / challenge 5 `Assignment5.java` | confirmed | The password is concatenated into the `prepareStatement` string. |
| `OSWE-16`–`18` | command injection / `CommandExecutionService.java` | confirmed | Input reaches `/bin/sh -c` by concatenation; task 4's deny-list strips only `;`, `&&` and `\|`, and the lesson's safety gate only asks for an acknowledgement phrase. |
| `OSWE-37` | path traversal / `ProfileZipSlip.java` | confirmed | Zip entry names are written without containment (Zip Slip). |
| `OSWE-38`–`44`, `46`–`48` | SQLi / SQL-injection lessons | confirmed | Each lesson concatenates its input into the executed statement. |
| `OSWE-49` | SQLi / `Servers.java` | confirmed | The `ORDER BY` column is concatenated. |
| `OSWE-50`, `51` | SQLi / `SqlInjectionLesson6a.java` | confirmed | The no-spaces and single-pass keyword filters are bypassable and feed lesson 6a's query. |
| `OSWE-52` | deserialization / `VulnerableComponentsLesson.java` | confirmed | XStream 1.4.5 `fromXML` on request XML. |
| `OSWE-57` | path traversal / WebWolf `FileServer.java` | confirmed | The multipart filename is resolved without containment. |
| `OSWE-68` | stored DOM XSS / `xxe.js` | confirmed | XXE-lesson comments posted as JSON are stored for all users and appended unescaped with jQuery. |
| `OSWE-70` | DOM XSS / `LessonContentView.js` | confirmed | The Backbone route `test/:param` writes the fragment into `.html()`. |

- `CHAIN-1` (`OSWE-8` + `OSWE-52`) and `CHAIN-2` (`OSWE-8` + `OSWE-16`) are accepted, Critical,
  `unauth-rce`: log in as `webgoat-admin` with the forced password, then the XStream gadget or the
  command injection. One member of each is `proven`; `OSWE-8` is `n/a`, since a configured credential
  has no route → sink path. WebGoat has no chain gate.
- `structural_proof_rate` 0.912, `candidate_path_hit_rate` 0.647, `call_resolution_ratio` 0.091.

**flaskr.** Fails, on one active `Medium` finding. `OSWE-1` (raised High, downgraded to Medium,
`likely`): `create_app` sets `SECRET_KEY` to a public constant and overrides it only from
`instance/config.py`, loaded with `silent=True`, and the copy has no such file. With the default key,
anyone can sign a session cookie carrying any `user_id` and act as that user. The verifier kept the
finding and downgraded it because exploitability depends on deployment. The finding describes the code
correctly; the Flask tutorial itself tells deployers to replace the key. The other three findings
(`OSWE-2` Low, `OSWE-3` Info, `OSWE-4` CSRF Medium) are `not-requested` and do not count. The README's
earlier "0 exploitable findings" on flaskr is not reproduced.

**BenchmarkJava** ([`results/benchmarkjava-sp10.json`](results/benchmarkjava-sp10.json)). Passes, on all
88 cases with none excluded.

| matrix | tp | fp | fn | tn | precision | recall |
|---|---|---|---|---|---|---|
| Semgrep alone | 41 | 15 | 3 | 29 | 0.732 | 0.932 |
| **oswe over Semgrep** (gate) | 41 | 0 | 0 | 15 | **1.000** | **1.000** |
| hybrid | 44 | 0 | 0 | 44 | 1.000 | 1.000 |

- All 15 Semgrep false positives were refuted and no true lead was lost. The three cases Semgrep missed
  were found independently: `00003` and `00029` (`hash`), `00004` (`trustbound`).
- These matrices read the analyzer's lead adjudications; a verifier rejection would turn a promoted lead
  into a refuted one. In six categories (`xss`, `weakrand`, `securecookie`, `crypto`, `hash`, `trustbound`)
  no finding reached the verifier: all are `Medium` or `Low`, so `not-requested`.
- The four `trustbound` hygiene findings are listed in the report as unverified, and `hygiene_findings`
  reads 0 because it counts accepted findings only.
- `structural_proof_rate` 1.000, `candidate_path_hit_rate` 0.471, `call_resolution_ratio` 0.205.

**Process observations** (not scored):

- *Verification policy against recall.* Only `High` findings and chain members are verified. Lower
  findings stay `not-requested`, and an active-only scorer ignores them: that alone costs NodeGoat four
  of seven. BenchmarkJava is unaffected, because `metrics.mjs` reads lead adjudications.
- *Class vocabulary.* Free-form class tokens (`xss-stored`, `xss-reflected`, `xss-dom`, `xss-stored-dom`)
  fall outside the scorer's synonym groups.
- *One flow reported twice.* NodeGoat `OSWE-1`/`2` (IDOR) and `OSWE-3`/`4` (`$where`) are one flow each,
  anchored at two sink lines, so the dedupe key (class + source + sink location) keeps both.
- *Orchestrator transcription.* The orchestrator retypes agent output into the pipeline and says it
  condensed it in places (the WebGoat analyzer transcript is empty, verifier explanations are
  shortened). In `xpathi` its first verifier prompt went out with an unfilled `<<FINDINGS>>`
  placeholder; the verifier returned an error, and the batch's one retry was spent on it.
- *A sink-table disagreement.* In `securecookie` the orchestrator chose not to report the 17 `addCookie`
  trust-boundary candidates that `java.md` lists as sinks, judging that they touch no server state.
- *Answer keys in reach.* The audits run from the repository root, where `benchmark/*-truth.json` live.
  The WebGoat orchestrator stated it did not open them, but nothing enforces that.
- *Servlet auth.* The graph classifies every BenchmarkJava servlet route as `unknown`, because servlet
  filters are not extracted, so the orchestrators read authentication from the source.

**Follow-up for the failed gates** (no threshold changed):

- NodeGoat recall: verify `Medium` and `Low` findings in benchmark runs, or score `not-requested`
  findings on their own line; and normalise the class vocabulary at aggregation instead of widening the
  scorer's synonyms after the fact.
- flaskr: this control is not clean for this auditor, because its default `SECRET_KEY` is a real
  insecure default. Before the next campaign, either choose a negative control without one, or decide
  how deployment-dependent defaults count. The gate stays failed for this campaign.
- Run future campaigns from a checkout without the truth manifests.

### SP10.2 — Verification depth

SP10.2 targets the causes of SP10's two failed gates: `--verify` sends `Medium` and `Low` findings to the
verifier, `vuln_class` gets one canonical vocabulary at aggregation, the scorer lists reported-but-unverified
matches separately, and the negative control no longer contains two real flaws. The SP10 results above
stand: its NodeGoat recall and `flaskr` gates stay **failed**.

| gate (read with `--verify all`, which is **not** the default) | target | status |
|---|---|---|
| NodeGoat — declared-set recall, active findings only | **7/7** | **pass** — 7 / 7 |
| NodeGoat — accepted multi-file chains, every member `proven` | **≥ 1** | **pass** — 1 (`CHAIN-1`, 3 files) |
| `flaskr-hardened` — active findings at `Medium` or `High`, or accepted chains | **0** | **pass** — 0 (two `Info`) |

#### Campaign protocol (fixed 2027-01-02, before any SP10.2 audit run)

**Auditor.** The plugin at `e9cb5a05c16040f4ad03510a145f90adea2ed7c2` (v0.3.0), Claude Code 2.1.322 and model `claude-opus-5-5`, as in SP10,
so that the plugin is the intended difference on NodeGoat. The Node version is recorded with the results.
One audit at a time, NodeGoat first.

**Isolated directory.** SP10 ran where the answer keys were readable. SP10.2 runs from a directory that
holds only the plugin and the two targets, prepared from the repository root:

```bash
mkdir -p ../oswe-campaign/external/NodeGoat/app ../oswe-campaign/external/flaskr-hardened
git archive e9cb5a05c16040f4ad03510a145f90adea2ed7c2 skills agents .claude-plugin | tar -x -C ../oswe-campaign
git -C external/NodeGoat -c core.autocrlf=false archive c5cb68a7084e4ae7dcc60e6a98768720a81841e8:app \
  | tar -x -C ../oswe-campaign/external/NodeGoat/app
git -C external/flask -c core.autocrlf=false archive 36e4a824f340fdee7ed50937ba8e7f6bc7d17f81:examples/tutorial \
  | tar -x -C ../oswe-campaign/external/flaskr-hardened
patch -p1 -d ../oswe-campaign/external/flaskr-hardened < benchmark/controls/flaskr-hardened.patch
rm -r ../oswe-campaign/external/NodeGoat/app/views/tutorial
find ../oswe-campaign -name "*truth*" -o -name "BENCHMARK.md" -o -name ".git"   # must print nothing
```

`app/views/tutorial/` explains NodeGoat's vulnerabilities, so it is removed. NodeGoat's own source comments
also name several of its flaws (`// Insecure use of eval()…`). They are part of the app, were present in SP9
and SP10, and are left in: recall on NodeGoat is therefore an optimistic figure for real code.

**Commands**, from `../oswe-campaign`, in Git Bash:

```bash
export DISABLE_AUTOUPDATER=1 MSYS_NO_PATHCONV=1
for target in external/NodeGoat/app external/flaskr-hardened; do
  npx -y @anthropic-ai/claude-code@2.1.322 -p --plugin-dir "$(pwd -W)" --model claude-opus-5-5 \
    --setting-sources project,local --strict-mcp-config --permission-mode bypassPermissions \
    --output-format json "/oswe:audit --verify all $target"
done
```

**Reading rules.** "Active", the multi-file-chain rule and the exploitable rule are those of SP10. A
completed run is final; only a run stopped by its environment (quota, crash, refused helper call) is
discarded and re-run unchanged.

**Reported without a gate**: `reported_unverified`; `candidate_path_hit_rate` on provisional-`High` findings
only (with `--verify all` its denominator grows, so the SP10 figure is not comparable); extra findings,
triaged as in SP9; wall time and number of verifier batches.

#### Gate read (campaign of 2027-01-02)

**Outcome: all three gates pass.** Both runs completed on their first attempt (exit code 0, no `is_error`,
all five report files written), on Node 24.13.0, and the plugin in the campaign directory was still
identical to the pinned commit afterwards. This is one run per target, so it does not measure variance.

| run | report (`.oswe/reports/`) | SHA-256 | wall time | verifier batches |
|---|---|---|---|---|
| NodeGoat | `oswe-report-2027-01-02-1056.json` | `73e6df93aa75f0ba44bee13f92fab15fc8ae2abdc0bd6ccef30f7bfb02a4265a` | 19 min | 8, of which 3 retried once |
| `flaskr-hardened` | `oswe-report-2027-01-02-1100.json` | `695c18a0bae507db7ed549f7b737ec5fd02085fddcb04e394f33397f056ef85f` | 4 min | 1 |

**NodeGoat** ([`results/nodegoat-sp10-2.json`](results/nodegoat-sp10-2.json)). 34 findings, all verified: 15
accepted, 19 downgraded, none rejected.

| truth entry | finding |
|---|---|
| `ng-a1-code-injection` | `OSWE-8`, `9`, `10`: accepted High, `proven` |
| `ng-a1-nosql-injection` | `OSWE-4`: accepted High, `proven` |
| `ng-ssrf` | `OSWE-21`: accepted High, `proven` |
| `ng-redos` | `OSWE-20`: accepted Medium, `proven` |
| `ng-a7-missing-access-control` | `OSWE-12`: accepted Low; `OSWE-7`: downgraded High to Medium |
| `ng-a3-stored-xss` | `OSWE-17`: downgraded (kept at Medium, lower confidence) |
| `ng-a10-open-redirect` | `OSWE-13`: downgraded Medium to Low |

- Two of the seven are found only through downgraded findings, which count as active, as in SP9 and SP10.
- `CHAIN-1` (accepted, Critical, `unauth-rce`): anonymous `POST /signup` (`index.js`) gives an authenticated
  session (`OSWE-31`, `session.js`), then `eval` (`OSWE-8`, `contributions.js`). Its evidence spans 3 files and
  both members are `proven`.
- Without a gate: `reported_unverified` is empty. `candidate_path_hit_rate` is 4 / 7 (0.571) on provisional-`High`
  findings and 0.176 on all active ones, `structural_proof_rate` 0.618, `call_resolution_ratio` 0.118.

The 22 active findings outside the truth set, checked against the source, `server.js` included (the audit's
scope left it out): 20 describe a real flaw (some twice) or a by-design behaviour,
and 2 are noisy (one flow reported twice).

| finding(s) | triage | reason |
|---|---|---|
| `OSWE-1`, `2` | confirmed, one flow reported twice | `/allocations/:userId` trusts the URL id (A4). |
| `OSWE-5` | overlap | The A7 root cause, followed to the update in `benefits-dao.js`. |
| `OSWE-3`, `6`, `28`, `32`, `33` | confirmed | User input printed by Swig, and `server.js` sets `autoescape: false`. The verifier could not see that setting, so it downgraded them. |
| `OSWE-14`, `15` | **noisy**, one flow reported twice | `server.js` sets `marked({sanitize: true})`, as already noted in SP9. Downgraded to lower confidence for lack of `server.js`, but kept at Medium. |
| `OSWE-22` | confirmed | The body fetched from an attacker's URL is returned as `text/html`. |
| `OSWE-34` | confirmed | The `csurf` middleware is commented out in `server.js`. |
| `OSWE-23` | confirmed | Login does not regenerate the session. |
| `OSWE-24` | confirmed primitive | `bodyParser.json()` lets a Mongo operator through as `userName`; no login bypass is shown, and it is rated Low. |
| `OSWE-19`, `29`, `30` | confirmed | Plaintext SSN and passwords; passwords of 1 to 20 characters accepted. |
| `OSWE-11`, `25`, `26`, `27` | confirmed, Low or Info | Error object rendered to the client, log injection, username enumeration (reported twice). |
| `OSWE-31` | by design | Open self-registration (Info), used as the chain's first step. |

**`flaskr-hardened`.** Two active findings, both `Info`, no chain: `OSWE-1` and `OSWE-2` are one flow, the
username enumeration that [`controls/README.md`](controls/README.md) listed beforehand.

**What this does and does not show**

- Verifying every finding recovers the four SP10 misses. The cost is real: these two runs reported about
  $10 of API usage. At the default level `high`, `Medium` and `Low` findings are still reported unverified.
- The verifier rejected nothing on NodeGoat. When a setting lies outside the scope it downgrades, so the
  memos false positive survives with lower confidence. Auditing `external/NodeGoat` whole would show it `server.js`.
- A scan of the run transcripts found no file access outside the campaign directory.
- Duplicates remain: one flow anchored at two sink lines is still two findings (`OSWE-1`/`2`, `14`/`15`, `26`/`27`).
- In both runs Claude Code refused the final command, which combined the checkpoint purge with an `rm -rf`. The
  reports were already written, and both runs ended with `.oswe/tmp/` gone.
