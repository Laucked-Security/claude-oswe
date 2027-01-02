// Canonical vuln_class vocabulary, applied at aggregation. Analyzers write free-form class tokens, so one
// flow could carry "stored-xss" in a partition and "xss" in another and never merge. Canonical names
// follow references/sarif-rule-map.json; an XSS subtype stays in the finding's title.
// idor / missing-authorization / broken-access-control are different bugs and stay separate.
// trust-boundary has no alias on purpose: its schema only allows Low/Info, so renaming an unusual
// spelling on a High finding would make that finding invalid and abort the audit.
const CANONICAL = {
  "xss": ["stored-xss", "xss-stored", "reflected-xss", "xss-reflected", "dom-xss", "xss-dom", "xss-stored-dom", "dom-based-xss", "persistent-xss", "xss-persistent",
    "cross-site-scripting", "stored-cross-site-scripting", "reflected-cross-site-scripting", "dom-based-cross-site-scripting"],
  "sqli": ["sql-injection"],
  "nosql-injection": ["nosqli"],
  "command-injection": ["os-command-injection", "cmd-injection"],
  "insecure-deserialization": ["deserialization", "unsafe-deserialization", "java-deserialization"],
  "path-traversal": ["directory-traversal", "file-path-traversal"],
  "open-redirect": ["unvalidated-redirect"],
  "redos": ["regex-dos", "regular-expression-dos"],
  "ssrf": ["server-side-request-forgery"],
  "xxe": ["xml-external-entity", "xml-external-entities"],
  "weak-crypto": ["weak-cryptography"],
  "weak-hashing": ["weak-hash"],
  "weak-randomness": ["weak-random"]
};

// alias -> canonical
export const CLASS_ALIASES = Object.freeze(Object.fromEntries(
  Object.entries(CANONICAL).flatMap(([canonical, aliases]) => aliases.map((a) => [a, canonical]))));

// The canonical class for a token; a token that is neither an alias nor a canonical name (ignoring case,
// outer spaces, and spaces, underscores or parentheses used as separators) is returned unchanged.
export function canonicalVulnClass(token) {
  const key = String(token).toLowerCase().replace(/[\s_()]+/g, "-").replace(/^-|-$/g, "");
  if (Object.hasOwn(CLASS_ALIASES, key)) return CLASS_ALIASES[key];
  return Object.hasOwn(CANONICAL, key) ? key : token;
}
