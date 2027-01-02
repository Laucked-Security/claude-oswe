import { test } from "node:test";
import assert from "node:assert/strict";
import { CLASS_ALIASES, canonicalVulnClass } from "../vuln-classes.mjs";

for (const t of ["dom-based-xss", "persistent-xss", "stored-cross-site-scripting", "reflected-cross-site-scripting", "XSS (stored)", "xss-stored", "stored-xss", "xss-reflected", "reflected-xss", "xss-dom", "dom-xss", "xss-stored-dom", "cross-site-scripting", "Stored XSS"])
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

test("a token named like an Object.prototype member is an unknown token", () => {
  for (const t of ["constructor", "toString", "__proto__"]) assert.equal(canonicalVulnClass(t), t);
});

test("every alias target is itself canonical (one lookup is enough)", () => {
  for (const [alias, target] of Object.entries(CLASS_ALIASES)) {
    assert.equal(canonicalVulnClass(alias), target);
    assert.equal(canonicalVulnClass(target), target);
  }
});
