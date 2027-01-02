# SP10 Closure and SP10.2 Verification Depth — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish and publish the SP10 campaign as it stands, then fix the causes of its two failed gates and measure the fix.

**Architecture:** Part A (Tasks 1–2) changes no auditor code: it runs the three missing BenchmarkJava categories, reads the last gate and corrects the README. Part B (Tasks 3–7) adds a `--verify` level, a canonical class vocabulary at aggregation, a scorer line for unverified matches, and a clean negative control, then re-measures NodeGoat and the control only.

**Tech Stack:** Node ≥ 20 ESM, `node --test`, no runtime dependency; Claude Code headless for the campaign runs; Python 3.12 + Flask for the control's own tests.

**Spec:** `benchmark/BENCHMARK.md` ("Campaign protocol", "Gate read", "Follow-up for the failed gates") and `docs/superpowers/specs/2026-11-05-oswe-sp10-app-graph-design.md`.

## Global Constraints

- **Part A finishes before any Part B change.** The SP10 auditor is fixed at `925924d`. Before each run, `git diff --quiet 925924d -- skills agents .claude-plugin` must exit 0.
- A completed run is final, whatever it shows. Only an environment failure (quota, crash, refused helper call) is discarded and re-run unchanged.
- SP10 gates and thresholds do not change. NodeGoat recall and flaskr stay **failed** for SP10.
- Audits run one at a time (they share `.oswe/tmp/`).
- Default behaviour of `/oswe:audit` stays the same: the default verify level is `high`.
- An SP9 report must score byte-identically: new scorer keys appear only when `carriesGraphData(report)` is true.
- `external/` and `.oswe/` are gitignored and never committed. The repository is public.
- Runtime helpers stay dependency-free. If a schema changes, regenerate `validators.mjs` with `npm run build`.
- Full check, both suites at once (baseline: 949 + 76 tests, 0 fail, 4 skipped):
  `(cd skills/audit/scripts && node --test) & (cd benchmark && node --test) & wait`, then `node .github/scripts/check-structure.mjs`.

## Review Focus

1. A run killed, then resumed after `vuln-classes.mjs` was edited: aggregation must recompute, not return the cached classes (Task 3).
2. An unusual spelling such as `Trust_Boundary` on a `High` finding: it must not become `trust-boundary`, whose schema only allows Low/Info, and abort the audit (Task 3).
3. `--verify` with no value, a wrong value or a different case: the audit stops with a clear message, never a silent default (Task 4).
4. `--verify all` when a verifier batch errors: the findings stay `not-requested` and appear in `gaps` (Task 4).
5. The hardened control started without its secret: it refuses to start (Task 6).

## Evidence behind the two fixes

Re-scoring the saved NodeGoat report offline, treating every unverified finding as accepted:

| scenario | recall | still missed |
|---|---|---|
| as run | 3/7 | stored XSS, ReDoS, open redirect, access control |
| everything verified | 6/7 | stored XSS (class `xss-stored`) |
| everything verified + XSS classes normalised | 7/7 | none |

Both fixes are needed. 7/7 is an upper bound: the verifier may still reject some of these findings. `candidate_path_hit_rate` falls from 0.625 to 0.231 when every finding is active, because its denominator grows, so it is not comparable across verify levels and is not an SP10.2 gate.

---

## Part A — finish the SP10 campaign (branch `feat/oswe-sp10-campaign`)

### Task 1: Run `crypto`, `hash` and `trustbound`

**Files:**
- Create: `external/run-remaining.sh` (gitignored)

**Interfaces:**
- Produces: `external/bench-sp10-reports/{crypto,hash,trustbound}.json`, next to the eight existing files.

The protocol pins Claude Code 2.1.322; 2.1.358 is installed. `npx` runs the pinned version without touching the installed one (checked: it prints `2.1.322 (Claude Code)`).

- [ ] **Step 1: Check the auditor is unchanged**

Run: `git diff --quiet 925924d -- skills agents .claude-plugin && echo unchanged`
Expected: `unchanged`

- [ ] **Step 2: Write `external/run-remaining.sh`**

```bash
#!/usr/bin/env bash
# BenchmarkJava categories left from the SP10 campaign, one at a time.
# usage: bash external/run-remaining.sh crypto [hash trustbound]
cd "$(dirname "$0")/.." || exit 1
export DISABLE_AUTOUPDATER=1 MSYS_NO_PATHCONV=1
repo="$(pwd -W)"
git diff --quiet 925924d -- skills agents .claude-plugin || { echo "auditor differs from 925924d"; exit 1; }
for c in "$@"; do
  [ -f "external/bench-sp10-reports/$c.json" ] && continue
  before="$(ls .oswe/reports/*.json)"
  start=$(date -u +%FT%TZ)
  npx -y @anthropic-ai/claude-code@2.1.322 -p --plugin-dir "$repo" --model claude-opus-5-5 \
    --setting-sources project,local --strict-mcp-config --permission-mode bypassPermissions \
    --output-format json "/oswe:audit --sarif external/bench-sp10/$c.sarif external/bench-sp10/$c" \
    > "external/campaign-logs/bj-$c.result.json" 2> "external/campaign-logs/bj-$c.stderr.txt"
  rc=$?
  new="$(comm -13 <(echo "$before") <(ls .oswe/reports/*.json))"
  echo "label=bj-$c rc=$rc start=$start end=$(date -u +%FT%TZ) new_reports=$new" | tee -a external/campaign-logs/runs.log
  [ "$rc" -eq 0 ] && [ "$(echo "$new" | grep -c .)" -eq 1 ] || { echo "stopped at $c"; exit 1; }
  cp "$new" "external/bench-sp10-reports/$c.json"
done
```

- [ ] **Step 3: Run it** — `bash external/run-remaining.sh <category>`, one foreground call per category (4 to 9 minutes each). Auto mode refused the 8th identical launch in November; if it refuses again, hand the command to the user.
Expected: three `rc=0` lines in `external/campaign-logs/runs.log`.

- [ ] **Step 4: Check the runs**

Run: `ls external/bench-sp10-reports | wc -l` and `grep -L '"is_error":false' external/campaign-logs/bj-{crypto,hash,trustbound}.result.json`
Expected: `11`, then no output.

### Task 2: Read the last gate, correct the README, open the PR

**Files:**
- Create: `benchmark/results/benchmarkjava-sp10.json`
- Modify: `benchmark/BENCHMARK.md` (gate table, run table, BenchmarkJava section), `README.md:44-46`, `README.md:237-261`

- [ ] **Step 1: Build the ledger and the metrics**

```bash
node benchmark/extract-oswe-adjudications.mjs --dir external/bench-sp10-reports --out external/oswe-adjudications-sp10.json
node benchmark/build-ledger.mjs --flagged external/flagged.json --oswe external/oswe-adjudications-sp10.json --out external/ledger-sp10.json
node benchmark/metrics.mjs --ledger external/ledger-sp10.json --truth external/BenchmarkJava/expectedresults-1.2.csv --out benchmark/results/benchmarkjava-sp10.json
```

Expected: `88 cases`. Any excluded case is reported by name in `BENCHMARK.md`, not dropped silently.

- [ ] **Step 2: Update `BENCHMARK.md`** — the gate row reads `oswe_over_semgrep`: **pass** only if precision is 1.000 and recall ≥ 0.98. Replace the `pending` run row with three rows (report name + `sha256sum`), and the "interim, 8 of 11" paragraph with the final matrix. For `trustbound`, state whether its Low hygiene findings were verified: the default target set excludes them, while the report's hygiene section lists only accepted ones.

- [ ] **Step 3: Correct the README.** Two claims are contradicted by the campaign, and both link `flaskr` to `docs/examples/python-safe.md`, which is a report on the in-repo fixture `test-fixtures/python/safe`, not on flaskr.
  - Lines 44-46: `**Low noise, measured.** On an 88-case OWASP BenchmarkJava sample it refuted all 15 of Semgrep's false positives. On real vulnerable code (OWASP NodeGoat) it finds and verifies a real RCE chain. See [Proven on real code](#proven-on-real-code) and the [SP10 campaign](benchmark/BENCHMARK.md), failed gates included.`
  - Lines 259-261: `And the control: on the Flask tutorial app (flaskr) the SP10 campaign reports one Medium finding, the tutorial's public default SECRET_KEY, which a deployer must replace. On the same campaign NodeGoat recall was 3 of 7 verified: the other four were reported but not sent to the verifier. Details in [BENCHMARK.md](benchmark/BENCHMARK.md).`

Run: `grep -n "0 exploitable" README.md`
Expected: no output.

- [ ] **Step 4: Run the full check** (Global Constraints). Expected: 0 fail.

- [ ] **Step 5: Commit, push, open the PR** — commit `docs(sp10): final campaign gate read, README claims corrected`; PR title `docs(sp10): validation campaign results`, base `master`. The body lists the six gates with pass/fail. The user merges.

---

## Part B — SP10.2 (branch `feat/oswe-sp10-2-verification`, from `master` once Part A is merged)

### Task 3: Canonical class vocabulary at aggregation

**Files:**
- Create: `skills/audit/scripts/vuln-classes.mjs`, `skills/audit/scripts/test/vuln-classes.test.mjs`
- Modify: `skills/audit/scripts/aggregate-findings.mjs`, `skills/audit/SKILL.md` (§4 rule 1)
- Test: `skills/audit/scripts/test/aggregate-findings.test.mjs`

**Interfaces:**
- Produces: `CLASS_ALIASES` (frozen object, alias → canonical) and `canonicalVulnClass(token: string): string`.

Canonical names follow `references/sarif-rule-map.json`. XSS subtypes collapse to `xss`; the subtype stays in the title. `idor`, `missing-authorization` and `broken-access-control` stay separate because they describe different bugs.

- [ ] **Step 1: Write the failing tests**

```js
for (const t of ["xss-stored", "stored-xss", "xss-reflected", "reflected-xss", "xss-dom", "dom-xss", "xss-stored-dom", "cross-site-scripting", "Stored XSS"])
  test(`${t} -> xss`, () => assert.equal(canonicalVulnClass(t), "xss"));
test("other aliases", () => {
  assert.equal(canonicalVulnClass("sql-injection"), "sqli");
  assert.equal(canonicalVulnClass("SQLi"), "sqli");
  assert.equal(canonicalVulnClass("deserialization"), "insecure-deserialization");
  assert.equal(canonicalVulnClass("weak-cryptography"), "weak-crypto");
});
test("unknown tokens and trust-boundary spellings are returned unchanged", () => {
  for (const t of ["idor", "Some New Class", "trust-boundary", "Trust_Boundary"]) assert.equal(canonicalVulnClass(t), t);
  assert.ok(!Object.values(CLASS_ALIASES).includes("trust-boundary"));
});
// aggregate-findings.test.mjs
test("stored-xss and xss on the same flow merge into one xss finding", () => {
  const r = aggregateFindings([raw("a-F001", "a", { vuln_class: "stored-xss" }), raw("b-F001", "b", { vuln_class: "xss" })]);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].vuln_class, "xss");
});
test("the cache version digest covers vuln-classes.mjs", () => {
  assert.notEqual(aggregateVersionDigest(), helperVersionDigest(HELPER_PATH)); // HELPER_PATH = aggregate-findings.mjs
});
```

- [ ] **Step 2: Run to verify failure** — `node --test test/vuln-classes.test.mjs test/aggregate-findings.test.mjs` from `skills/audit/scripts`. Expected: module not found.

- [ ] **Step 3: Implement `canonicalVulnClass`.** Key = trimmed, lower-cased, runs of spaces/underscores → `-`. Return the alias target if the key is an alias, the key if it is already a canonical target, otherwise the token unchanged. Aliases:

| canonical | aliases |
|---|---|
| `xss` | `stored-xss`, `xss-stored`, `reflected-xss`, `xss-reflected`, `dom-xss`, `xss-dom`, `xss-stored-dom`, `cross-site-scripting` |
| `sqli` | `sql-injection` |
| `nosql-injection` | `nosqli` |
| `command-injection` | `os-command-injection`, `cmd-injection` |
| `insecure-deserialization` | `deserialization`, `unsafe-deserialization`, `java-deserialization` |
| `path-traversal` | `directory-traversal`, `file-path-traversal` |
| `open-redirect` | `unvalidated-redirect` |
| `redos` | `regex-dos`, `regular-expression-dos` |
| `ssrf` | `server-side-request-forgery` |
| `xxe` | `xml-external-entity`, `xml-external-entities` |
| `weak-crypto` | `weak-cryptography` |
| `weak-hashing` | `weak-hash` |
| `weak-randomness` | `weak-random` |

- [ ] **Step 4: Use it in `aggregateFindings`** — map every raw finding's `vuln_class` before grouping. Export `aggregateVersionDigest(): string` = `sha256Hex(helperVersionDigest(aggregate-findings.mjs) + helperVersionDigest(vuln-classes.mjs))` and use it for both the cache lookup and the store. State the rule in SKILL.md §4 rule 1.

- [ ] **Step 5: Run the full check.** Expected: 0 fail, goldens unchanged.

- [ ] **Step 6: Commit** — `feat(sp10.2): canonical vuln_class at aggregation`. The body notes that SARIF/JUnit fingerprints change once for findings that used an alias.

### Task 4: `--verify high|medium|all`

**Files:**
- Modify: `skills/audit/scripts/parse-audit-args.mjs`, `skills/audit/scripts/apply-verdicts.mjs:246-257`, `skills/audit/SKILL.md` (§0, §6, §6b, §7 Coverage), `README.md` (Usage), `.claude-plugin/plugin.json` (`0.3.0`)
- Test: `test/parse-audit-args.test.mjs`, `test/apply-verdicts.test.mjs`

**Interfaces:**
- Produces: `parseArgs()` returns an extra `verifyLevel: "high" | "medium" | "all"`, default `"high"`, on success and failure. `applyVerdicts({ findings, chains, batches, structural, verify_level })`, where an omitted `verify_level` means `"high"`.

| level | findings that must be dispatched, besides chains and their members |
|---|---|
| `high` | provisional `High` |
| `medium` | provisional `High` and `Medium` |
| `all` | every finding |

The checkpoint run id does not include the level: verifier batches are cached by content and `apply-verdicts` by its whole input, so a resumed run with another level recomputes what differs.

- [ ] **Step 1: Write the failing tests**

```js
// parse-audit-args.test.mjs — also add verifyLevel: "high" to the existing defaults deepEqual
test("--verify all src/api", () => {
  const r = call("--verify all src/api");
  assert.equal(r.out.verifyLevel, "all"); assert.equal(r.out.scope, "src/api");
});
for (const bad of ["--verify", "--verify low", "--verify ALL", "--verify --concurrency 2"])
  test(`${bad} -> exit 1`, () => { const r = call(bad); assert.equal(r.code, 1); assert.match(r.stderr, /--verify must be one of high, medium, all/); });

// apply-verdicts.test.mjs — one Medium finding, no chain, no batch
const lone = (verify_level) => applyVerdicts({ findings: [finding("OSWE-1", "Medium")], chains: [], batches: [], verify_level });
test("verify_level omitted or high: an undispatched Medium is allowed", () => {
  assert.equal(lone(undefined).ok, true); assert.equal(lone("high").ok, true);
});
test("verify_level medium/all: an undispatched Medium is an orchestrator-input error", () => {
  for (const l of ["medium", "all"]) { const r = lone(l); assert.equal(r.error_kind, "orchestrator-input"); assert.match(r.error, /required target finding:OSWE-1 was not dispatched/); }
});
test("verify_level medium leaves Low optional, all requires it", () => {
  const low = (l) => applyVerdicts({ findings: [finding("OSWE-1", "Low")], chains: [], batches: [], verify_level: l });
  assert.equal(low("medium").ok, true); assert.equal(low("all").ok, false);
});
test("an unknown verify_level is an orchestrator-input error", () => assert.equal(lone("everything").error_kind, "orchestrator-input"));
test("verify_level all with an errored batch: finding not-requested + gap", () => {
  const r = applyVerdicts({ findings: [finding("OSWE-1", "Low")], chains: [], verify_level: "all",
    batches: [{ batch_id: "B1", expected_targets: [{ target_type: "finding", target_id: "OSWE-1" }], response: { status: "error", verdicts: [] } }] });
  assert.equal(r.findings[0].verification_status, "not-requested"); assert.equal(r.gaps.length, 1);
});
```

- [ ] **Step 2: Run both test files.** Expected: the new tests fail.
- [ ] **Step 3: Implement** both helpers. An omitted `verify_level` must leave `verdictsInputDigest` unchanged.
- [ ] **Step 4: Update `SKILL.md`** — §0 reads `{scope, sarifPath, concurrency, verifyLevel}`; §6 "Build the target set" uses the table above; §6b input always includes `"verify_level"`; §7 Coverage states the level and how many findings were left unverified because of it.
- [ ] **Step 5: Document the flag in README Usage**, with its cost: `all` would have sent 18 more NodeGoat findings and 37 more WebGoat findings to the verifier, i.e. about 4 and 8 extra batches of 5.
- [ ] **Step 6: Run the full check** and `claude plugin validate . --strict`. Expected: 0 fail, valid.
- [ ] **Step 7: Commit** — `feat(sp10.2): --verify level, enforced by apply-verdicts`

### Task 5: Score unverified matches on their own line

**Files:**
- Modify: `benchmark/score-nodegoat.mjs`, `benchmark/results/nodegoat-sp10.json`, `benchmark/results/webgoat-sp10.json`
- Test: `benchmark/score-nodegoat.test.mjs`

**Interfaces:**
- Produces: `reported_unverified: [{ id, vuln_class, file }]`, the missed truth entries matched by a `not-requested` finding. Last key of the result, inside the `carriesGraphData` branch. It never counts toward `recall`.

- [ ] **Step 1: Write the failing test** — with the file's `spFinding` helper, a `not-requested` finding matching `v-xss` gives `reported_unverified.map(x => x.id)` equal to `["v-xss"]` and leaves `recall` unchanged; a `rejected` one gives `[]`. Add the key to the existing SP10 `Object.keys` assertion. The SP9 key test stays as it is.
- [ ] **Step 2: Run it** — `node --test score-nodegoat.test.mjs` from `benchmark`. Expected: fail.
- [ ] **Step 3: Implement**, and append `reported_unverified=<n>` to the CLI summary line when the key exists.
- [ ] **Step 4: Regenerate both SP10 score files** with the commands in `BENCHMARK.md`. Expected: the diff only adds `reported_unverified` — NodeGoat: `ng-redos`, `ng-a10-open-redirect`, `ng-a7-missing-access-control`; WebGoat: `[]`.
- [ ] **Step 5: Run the full check, commit** — `feat(sp10.2): scorer reports unverified matches separately`

### Task 6: Clean control, isolated campaign directory, pre-registered protocol

**Files:**
- Create: `benchmark/controls/flaskr-hardened.patch`, `benchmark/controls/README.md`
- Modify: `benchmark/BENCHMARK.md` (new section "SP10.2 campaign protocol")

flaskr cannot serve as the control with `--verify all`: besides the `SECRET_KEY`, its missing CSRF protection was reported as Medium and simply never verified. The replacement is flaskr with exactly those known flaws fixed, so a remaining Medium/High finding is noise or a real bug we missed.

- [ ] **Step 1: Write the patch** against `external/flaskr`:
  - `flaskr/__init__.py`: outside tests, `SECRET_KEY=os.environ["FLASKR_SECRET_KEY"]`, no default and no silent `config.py` fallback; `SESSION_COOKIE_SAMESITE="Lax"`; `CSRFProtect(app)` from Flask-WTF.
  - `flaskr/auth.py`: `/logout` accepts POST only.
  - Templates: a hidden `csrf_token` input in the five existing forms (login, register, create, update, delete); the logout link in `base.html` becomes a POST form with the token.
  - `pyproject.toml`: dependency `flask-wtf`. `tests/conftest.py`: `SECRET_KEY="test"`, `WTF_CSRF_ENABLED=False`, `logout()` uses POST.
  - New `tests/test_hardening.py`: `create_app()` without `FLASKR_SECRET_KEY` raises `KeyError`; with CSRF enabled, `POST /auth/login` without a token returns 400; `GET /auth/logout` returns 405.

- [ ] **Step 2: Prove it applies and works**

```bash
cp -r external/flaskr external/flaskr-hardened
patch -p1 -d external/flaskr-hardened < benchmark/controls/flaskr-hardened.patch
python -m venv external/.control-venv
external/.control-venv/Scripts/python -m pip install -q pytest -e external/flaskr-hardened
external/.control-venv/Scripts/python -m pytest -q external/flaskr-hardened
```

Expected: all pass, including the three hardening tests.

- [ ] **Step 3: Write `benchmark/controls/README.md`** — the origin (Pallets tutorial 1.0.0, BSD-3-Clause), the base digest from the SP10 protocol, these commands, and one sentence stating that the control was patched by the maintainer because the original has two real flaws.

- [ ] **Step 4: Document the isolated campaign directory.** SP10 ran where the answer keys were readable. SP10.2 runs from a directory with no repository, truth file or `BENCHMARK.md`:

```bash
mkdir ../oswe-campaign
git archive <sp10.2-sha> skills agents .claude-plugin | tar -x -C ../oswe-campaign
mkdir -p ../oswe-campaign/external/NodeGoat
cp -r external/NodeGoat/app ../oswe-campaign/external/NodeGoat/app
cp -r external/flaskr-hardened ../oswe-campaign/external/
rm -r ../oswe-campaign/external/NodeGoat/app/views/tutorial
find ../oswe-campaign -name "*truth*" -o -name "BENCHMARK.md" -o -name ".git"
```

Expected: the last command prints nothing. `app/views/tutorial/` is removed because those pages explain NodeGoat's vulnerabilities. The SP10 report does not list them as analysed, but nothing prevented reading them.

- [ ] **Step 5: Write the protocol section**: auditor SHA, exact Claude Code version and model, the two commands with `--verify all`, and these gates, committed before any run:

| gate | target |
|---|---|
| NodeGoat declared-set recall (active findings) | 7/7 |
| NodeGoat accepted multi-file chains, every member `proven` | ≥ 1 |
| flaskr-hardened active findings at Medium or High, or accepted chains | 0 |

Reported without a gate: `reported_unverified`, the hit rate on provisional-High findings only, extra findings triaged as in SP9, wall time and number of verifier batches. State that the gates are read with `--verify all`, which is not the default.

- [ ] **Step 6: Commit** — `docs(sp10.2): hardened control and pre-registered protocol`

### Task 7: Run SP10.2 and read the gates

**Files:**
- Create: `benchmark/results/nodegoat-sp10-2.json`
- Modify: `benchmark/BENCHMARK.md`, `README.md` ("Proven on real code", figures only)

NodeGoat (13 min in SP10, plus the extra verification) and the control (5 min in SP10) only. WebGoat and the 11 BenchmarkJava categories wait for the SP11 campaign: SP11 replaces the partitioning, so they must be re-run then anyway.

- [ ] **Step 1: Check the protocol commit precedes the runs** and the campaign directory passes Task 6 Step 4.
- [ ] **Step 2: Run both audits** from `../oswe-campaign`, one at a time, in the user's terminal.
- [ ] **Step 3: Score** — `node benchmark/score-nodegoat.mjs --report <report> --truth benchmark/nodegoat-truth.json --out benchmark/results/nodegoat-sp10-2.json`
- [ ] **Step 4: Write the gate read** with report SHA-256 values, pass or fail as observed, and the triage of extra findings.
- [ ] **Step 5: Run the full check, commit, push, open the PR** — `feat(sp10.2): verification depth and class vocabulary`. The user merges.

---

## After this plan

**SP11 (slices and cost)** needs its own design before a plan: graph-derived slices instead of the 12-partition budget, a cross-run cache, `--diff`, `--dry-run`. SP10 gives it one measured target: WebGoat's 242 lesson routes fall into one 208-file partition capped at 50 candidate paths, which leaves the path-traversal and XXE truth entries without any.

Not covered here, and worth a decision during SP11: one flow reported twice when it is anchored at two sink lines, and servlet filters missing from the graph's auth classification.
