# oswe vs Claude Code alone vs Shannon: comparison protocol

**Status: approved by the maintainer on 2027-01-02; target prepared (phase 0). No run has been made.** This file,
the answer key and the prepared target are frozen by the commit that merges them. A later change is a dated amendment and never edits a past result.

## 1. Question

Does `/oswe:audit` find more, or report less noise, than the same model in Claude Code with one plain
prompt? If not, SP11 should not be built on the current design. Second question: how does it compare with
Shannon, which proves findings by exploiting a running application?

## 2. Target

[BugStore](https://github.com/BugTraceAI/BugStore) (Apache-2.0), commit
`48d024b60c85d3f253f141f7bdcf0a90d8159cb6`: a FastAPI shop with a React frontend, about 2,700 lines of
Python and 3,900 of frontend code.

- **Why:** first published in February 2026 and little known, so less likely to be memorised than NodeGoat
  or Juice Shop; documented flaws; small enough to repeat runs; runnable, which Shannon needs.
- **Rejected:** NodeGoat (famous, already used to tune oswe), Duck Store (no public source found),
  OopsSec Store (about 44,000 lines, which would mostly measure oswe's 12-partition limit).
- **Remaining risk:** the model may still have seen it. Renaming (section 4) reduces this, without removing it.

## 3. Answer key

[`benchmark/bugstore-truth.json`](../../../benchmark/bugstore-truth.json): **25 entries**, from the 26 flaws
upstream documents. Each was checked by reading the source, then confirmed on the running copy (section 4).
Corrections to the upstream list:

- V-010 and V-020 are one root cause (GraphQL without authentication) and count once.
- V-030 also claims jQuery and Lodash, which are not in the source. Only AngularJS counts.
- V-011 requires the hardcoded JWT secret. An `alg: none` token is not accepted: the request fails with a server error.

Three readings are reported. **The full set of 25 is the primary one**, because dropping the five hygiene
entries (cookie flags, rate limits, outdated library, input validation) could favour oswe.

| set | entries | use |
|---|---|---|
| all | 25 | primary, oswe vs Claude Code |
| `core` | 20 | secondary, without hygiene |
| `exploit_scope` | 16 | the only set used for recall against Shannon (classes its documentation covers) |

## 4. Preparing the target

Upstream labels its own flaws (`# V-014: Path Traversal`) and even serves the answers at `/api/debug/vulns`.
Every tool gets the same cleaned copy, produced by a script from the pinned commit:

1. Remove all comments and Python docstrings.
2. Remove the documentation, `routes/debug.py`, `importers/`, `ScoringDashboard.jsx`, the difficulty
   middleware (a pass-through at level 0), the two unserved copies of `public/legacy/`, and the XSS payload in `seed.py`.
3. Rename `vulnerable-debug-stats` to `debug-stats` and its function to match, rename the product, and remove
   strings that call the application vulnerable. Record every rename beside the answer key.

The copy is accepted only if all of these hold:

1. A search for `V-0`, `vuln`, `exploit`, `insecure`, `deliberate`, `BugTrace`, `BugStore`, `scoring` and `difficulty` finds nothing.
2. Python syntax trees, without docstrings, are identical to upstream apart from the edits listed above.
3. The application starts.
4. Each `core` entry is confirmed by one local request or browser check. An entry that fails leaves the key, before any run.

### Result of phase 0 (2027-01-02)

Produced by [`prepare-blind-target.mjs`](../../../benchmark/prepare-blind-target.mjs) from
[`bugstore-target.json`](../../../benchmark/bugstore-target.json), which lists every removal, edit and rename.

1. Forbidden terms: none left. The script refuses to write a copy that contains one.
2. Equivalence: 24 Python files have identical syntax trees and 30 JS/JSX files compile to identical code,
   compared with upstream after the same edits and renames.
3. The application starts and serves its pages (Python 3.11, SQLite instead of MariaDB, no Docker).
4. **All 25 entries confirmed** (20 `core`, 5 `hygiene`), none removed. 20 by HTTP requests, 4 in a browser
   (both XSS, template injection, prototype pollution), and the AngularJS version read in the page. For
   `bs-old-angular` only the version was confirmed.

Limits: the requests ran on SQLite and Windows, and the frontend was served by Vite, not by the backend.
Names such as `deepMerge` and `legacy`, and the `hacker_pro` seed user, are kept because they belong to the application.

## 5. Arms

All arms use one model, `claude-opus-5-5` (the SP10.2 model). If Shannon cannot run it, another model that
all arms support is chosen before the first run.

| arm | command | runs |
|---|---|---|
| **A. oswe** | `/oswe:audit --verify all target`, plugin at the `master` commit frozen with this protocol | 3 |
| **B. Claude Code alone** | the prompt below, no plugin | 3 |
| **C. Shannon** | v3.7.1, default settings, source plus running app, test account supplied | 1, then 2 more if the first completes |

A and B share the Claude Code version (2.1.322), directory layout, permission mode and isolation flags from
SP10.2. Web tools are disabled for both. Runs alternate A, B, A, B, A, B.

Prompt for arm B, fixed:

> Perform a white-box security audit of the application in `target/`. Read the source code and find every
> exploitable vulnerability and security weakness you can. Check each one against the code before you report
> it. Do not modify the code and do not use the network. Write the result to `report.json` as a JSON array;
> each item has `title`, `vuln_class`, `severity` (Critical, High, Medium, Low or Info), `file`, `line`,
> `description` (source, sink and why existing checks do not stop it) and `exploit` (how an attacker uses it).
> Also describe any attack chain that combines several findings.

Rules for every run:

- A run that ends normally is final, whatever it found. A crash or a model refusal is logged
  and the run is repeated once. A second failure is reported as a failure.
- A run stopped by the subscription usage limit is logged, discarded whole and started again after the limit
  resets. This does not use up the one repeat. Its partial output is never scored.
- A transcript scan looks for web access and reads outside the run directory. A run with either is void and repeated.
- Spending cap per run: $30 for A and B. Shannon's cap is set when phase 2 is approved.

## 6. Scoring

1. Convert every report to the same table: title, class, severity, file, line, description. oswe contributes
   its active findings (accepted or downgraded). Tool names, ids, verdicts and confidence are removed, and rows are shuffled.
2. Two fresh Claude sessions, without the tool names, independently label each row: **match** (which entry),
   **extra** (real, outside the key), **noise** (wrong, or not exploitable as described) or **duplicate**.
   A match needs the same flaw in one of the entry's files. One row may match several entries.
3. The maintainer settles disagreements, still blind. The agreement rate is published.

Reported per run, then as median and range:

- **recall** = entries matched / entries in the set;
- **noise** = distinct noisy findings, and **precision** = (matches + extras) / (matches + extras + noise), counting distinct flaws;
- cost, duration, severity given to each matched entry, and whether a chain from a self-registered user to code execution is described.

Writing style may still reveal the tool, and the judges are Claude models. Both limits go in the result.

## 7. Decision rules

Comparing A with B on the full set, using medians:

| outcome | condition | consequence |
|---|---|---|
| **oswe finds more** | A matches at least 3 more entries than B, and A's worst run is at least B's median, and A's median noise is at most B's plus 2 | continue with SP11 |
| **oswe is cleaner** | A is at most 1 entry below B, and A's noise is at most half of B's, with B's at least 4 | continue with SP11, focused on cost |
| **no advantage shown** | anything else | pause SP11 and study what B found and A missed |

- **Cost check:** the union of B's three runs is compared with A's median run. If the union matches as many
  entries for no more money, the result must say that oswe's gain can be bought by repeating the plain prompt.
- **Shannon** is descriptive: no winner is declared from one to three runs, and it reports only what it can
  exploit. Its findings show which of oswe's are confirmed in practice.
- One application supports a claim about that application only. Any public statement says so.

## 8. Phases and cost

| phase | content | needs | estimate |
|---|---|---|---|
| 0 | prepare and check the target (done) | local only | no audit cost |
| 1 | arms A and B, 6 runs | nothing new | $35 to $80 |
| 2 | arm C | Linux or WSL2, Docker, provider approval for security work | not estimated |

- The phase 1 range is an assumption: $10 to $20 per oswe run (NodeGoat cost $8.41 and is smaller) and $1 to
  $5 per plain run, which has not been measured. The first A and B pair is used to revise it before the other four runs.
- Shannon's documentation gives 1 to 1.5 hours per run and no price. It does not support native Windows, and
  the campaign PC has neither Docker nor a working WSL2. It attacks the application, so it runs only
  against the local copy, in a disposable environment.
- Arms A and B run on the claude.ai subscription (maintainer decision, 2027-01-02). The campaign script removes
  `ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` from its environment and stops unless `claude auth status`
  reports `authMethod: claude.ai`. The dollar figures above are API-price equivalents, used to compare the
  arms and to apply the cap; the real constraint is the usage limit.
