import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stripComments, applyEdits, findLeaks, prepareTarget } from "./prepare-blind-target.mjs";

test("python: comments and docstrings go, strings and code stay", async () => {
  const src = [
    '"""Module doc. V-001"""', "import os", "# V-014: whole line", "", "class A:", '    """Doc."""', "    x = 1  # V-006",
    "", "def f(q):", '    """', "    V-001: é multi-line", '    """', '    sql = f"SELECT # {q}"', "    return sql", "",
  ].join("\n");
  assert.equal(await stripComments("a.py", src),
    ["import os", "", "class A:", "    x = 1", "", "def f(q):", '    sql = f"SELECT # {q}"', "    return sql", ""].join("\n"));
});

test("python: a body that was only a docstring keeps a valid body", async () => {
  assert.equal(await stripComments("a.py", 'def f():\n    """only"""\n'), "def f():\n    pass\n");
});

test("jsx: line, block, attribute and braced comments go; URLs and text stay", async () => {
  const src = [
    "// V-002", "const u = 'https://x.test/a'; // tail", "const V = () => (", "    <p", "        /* V-003 */",
    "        title={u}", "    >", "        {/* V-002: planted */}", "        // text", "        {u}", "    </p>", ");", "",
  ].join("\n");
  assert.equal(await stripComments("a.jsx", src),
    ["const u = 'https://x.test/a';", "const V = () => (", "    <p", "        title={u}", "    >", "        // text", "        {u}", "    </p>", ");", ""].join("\n"));
});

test("html, css and config comments go; a shebang stays", async () => {
  assert.equal(await stripComments("a.html", "<a>\n  <!-- V-004 -->\n</a>\n"), "<a>\n</a>\n");
  assert.equal(await stripComments("a.css", "/* x\n y */\na{}\n"), "a{}\n");
  assert.equal(await stripComments("run.sh", "#!/bin/bash\n# V\necho '#1'\n"), "#!/bin/bash\necho '#1'\n");
  assert.equal(await stripComments("Dockerfile", "# V\nRUN x\n"), "RUN x\n");
});

test("source the parser cannot read is an error, not a silent partial strip", async () => {
  await assert.rejects(stripComments("a.py", "def (:\n  ]]"), /a\.py.*parse/);
});

test("an edit must match exactly once", () => {
  assert.equal(applyEdits("a b", [{ from: "a", to: "$&" }], "f"), "$& b");
  assert.throws(() => applyEdits("a a", [{ from: "a", to: "c" }], "f"), /f.*2/);
  assert.throws(() => applyEdits("b", [{ from: "a", to: "c" }], "f"), /f.*0/);
});

test("findLeaks reports forbidden terms in contents and in file names, ignoring case", () => {
  assert.deepEqual(findLeaks(new Map([["ok.py", "x"], ["a.py", "1\nVULN"], ["vuln.js", ""]]), ["vuln"]),
    ["a.py:2: vuln", "vuln.js: name contains vuln"]);
});

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "oswe-blind-"));
  const src = join(root, "src");
  mkdirSync(join(src, "docs"), { recursive: true });
  writeFileSync(join(src, "docs", "walkthrough.md"), "answers");
  writeFileSync(join(src, "app.py"), "# V-001\nNAME = 'BugStore'\ndebug()\n");
  writeFileSync(join(src, "logo.png"), Buffer.from([0x89, 0, 0xff, 0x0a]));
  return { src, out: join(root, "out") };
}
const config = { remove: ["docs"], edits: [{ file: "app.py", from: "debug()\n", to: "" }], renames: [["BugStore", "Shop"]], forbidden: ["V-0", "bugstore"] };

test("prepareTarget removes, edits, strips and renames; binaries are copied unchanged", async () => {
  const { src, out } = fixture();
  await prepareTarget(src, out, config);
  assert.equal(readFileSync(join(out, "app.py"), "utf8"), "NAME = 'Shop'\n");
  assert.ok(!existsSync(join(out, "docs")));
  assert.deepEqual([...readFileSync(join(out, "logo.png"))], [0x89, 0, 0xff, 0x0a]);
});

test("prepareTarget writes nothing when a term leaks, a path is unknown or the output exists", async () => {
  const { src, out } = fixture();
  await assert.rejects(prepareTarget(src, out, { ...config, renames: [] }), /app\.py:1: bugstore/);
  await assert.rejects(prepareTarget(src, out, { ...config, remove: ["docs", "nope"] }), /nope/);
  await assert.rejects(prepareTarget(src, out, { ...config, edits: [{ file: "zz.py", from: "a", to: "" }] }), /zz\.py/);
  assert.ok(!existsSync(out));
  mkdirSync(out);
  await assert.rejects(prepareTarget(src, out, config), /exists/);
});

test("keepComments applies edits and renames only, without the leak check", async () => {
  const { src, out } = fixture();
  await prepareTarget(src, out, config, { keepComments: true });
  assert.equal(readFileSync(join(out, "app.py"), "utf8"), "# V-001\nNAME = 'Shop'\n");
});
