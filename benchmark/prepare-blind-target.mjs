// Produces a copy of a deliberately vulnerable application without the comments, documents and strings
// that reveal its flaws, so that audit tools can be compared on it. Zero dependency, Node >= 20.
//
// Usage: node prepare-blind-target.mjs <source-dir> <output-dir> [--config <json>] [--keep-comments]
// Config: { remove: [path], edits: [{file, from, to}], renames: [[from, to]], forbidden: [term] }.
// Order: remove paths, apply edits, strip comments and docstrings, rename, look for forbidden terms.
// --keep-comments skips the strip and the search: it is the reference for the equivalence check.
// Nothing is written unless every step succeeds.
import { readFileSync, writeFileSync, readdirSync, mkdirSync, existsSync } from "node:fs";
import { join, dirname, basename, extname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseSource } from "../skills/audit/scripts/graph/parser.mjs";

const PARSED = { ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript" };
const MARKUP = { ".html": /<!--[\s\S]*?-->/g, ".css": /\/\*[\s\S]*?\*\//g };
const HASH_COMMENTS = /^(Dockerfile.*|Caddyfile.*|\.gitignore|\.dockerignore|requirements.*\.txt|.*\.(ya?ml|toml|sh))$/;

const isComment = (node) => node.type === "comment";

function docstring(node) {
  if (node.type !== "module" && node.type !== "block") return null;
  const body = node.namedChildren.filter((c) => !isComment(c));
  const first = body[0];
  if (first?.type !== "expression_statement" || first.namedChildren.length !== 1) return null;
  if (!["string", "concatenated_string"].includes(first.namedChildren[0].type)) return null;
  return { node: first, text: node.type === "block" && body.length === 1 ? "pass" : "" };
}

function collect(node, lang, cuts) {
  const emptyBraces = node.type === "jsx_expression" && node.namedChildren.length > 0 && node.namedChildren.every(isComment);
  if (isComment(node) || emptyBraces) {
    cuts.push({ start: node.startIndex, end: node.endIndex, text: "" });
    return;
  }
  const doc = lang === "python" ? docstring(node) : null;
  if (doc) cuts.push({ start: doc.node.startIndex, end: doc.node.endIndex, text: doc.text });
  for (const child of node.namedChildren) if (child.id !== doc?.node.id) collect(child, lang, cuts);
}

// A cut that leaves its line empty takes the line with it; a trailing one takes the spaces before it.
function cut(text, cuts) {
  for (const { start, end, text: replacement } of [...cuts].sort((a, b) => b.start - a.start)) {
    let s = start, e = end;
    if (!replacement) {
      while (e < text.length && " \t\r".includes(text[e])) e++;
      const endsLine = e === text.length || text[e] === "\n";
      if (endsLine) while (s > 0 && " \t".includes(text[s - 1])) s--;
      else e = end;
      if (endsLine && (s === 0 || text[s - 1] === "\n")) e = Math.min(e + 1, text.length);
    }
    text = text.slice(0, s) + replacement + text.slice(e);
  }
  return text;
}

export async function stripComments(file, text) {
  const ext = extname(file).toLowerCase(), name = basename(file);
  const lang = PARSED[ext];
  if (lang) {
    const tree = await parseSource(lang, text);
    try {
      if (tree.rootNode.hasError) throw new Error(`${file}: cannot parse, comments not stripped`);
      const cuts = [];
      collect(tree.rootNode, lang, cuts);
      return cut(text, cuts);
    } finally {
      tree.delete();
    }
  }
  if (MARKUP[ext]) return cut(text, [...text.matchAll(MARKUP[ext])].map((m) => ({ start: m.index, end: m.index + m[0].length, text: "" })));
  if (HASH_COMMENTS.test(name)) return text.replace(/^[ \t]*#(?!!).*(\n|$)/gm, "");
  return text;
}

export function applyEdits(text, edits, file) {
  for (const { from, to } of edits) {
    const found = text.split(from).length - 1;
    if (found !== 1) throw new Error(`${file}: edit must match once, matched ${found} times: ${from.slice(0, 80)}`);
    text = text.replace(from, () => to);
  }
  return text;
}

export function findLeaks(files, terms) {
  const leaks = [];
  for (const [file, text] of files) {
    for (const term of terms) {
      const t = term.toLowerCase();
      if (file.toLowerCase().includes(t)) leaks.push(`${file}: name contains ${term}`);
      text.split("\n").forEach((line, i) => { if (line.toLowerCase().includes(t)) leaks.push(`${file}:${i + 1}: ${term}`); });
    }
  }
  return leaks;
}

export async function prepareTarget(source, output, { remove, edits, renames, forbidden }, { keepComments = false } = {}) {
  if (existsSync(output)) throw new Error(`${output} already exists`);
  for (const path of remove) if (!existsSync(join(source, path))) throw new Error(`nothing to remove at ${path}`);
  const removed = (file) => remove.some((path) => file === path || file.startsWith(`${path}/`));
  const files = readdirSync(source, { recursive: true, withFileTypes: true }).filter((e) => e.isFile())
    .map((e) => join(e.parentPath ?? e.path, e.name).slice(join(source, "/").length).replaceAll("\\", "/"))
    .filter((file) => !removed(file)).sort();
  for (const { file } of edits) if (!files.includes(file)) throw new Error(`edit for a file that is not kept: ${file}`);

  const texts = new Map(), binaries = new Map();
  for (const file of files) {
    const bytes = readFileSync(join(source, file));
    if (bytes.includes(0)) { binaries.set(file, bytes); continue; }
    let text = applyEdits(bytes.toString("utf8"), edits.filter((e) => e.file === file), file);
    if (!keepComments) text = await stripComments(file, text);
    for (const [from, to] of renames) text = text.replaceAll(from, () => to);
    texts.set(file, text);
  }
  if (!keepComments) {
    const leaks = findLeaks(new Map([...texts, ...[...binaries.keys()].map((f) => [f, ""])]), forbidden);
    if (leaks.length) throw new Error(`the copy still reveals its flaws:\n${leaks.join("\n")}`);
  }
  for (const [file, content] of [...texts, ...binaries]) {
    mkdirSync(dirname(join(output, file)), { recursive: true });
    writeFileSync(join(output, file), content);
  }
  return { files: files.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const keepComments = args.includes("--keep-comments");
  const at = args.indexOf("--config");
  const configPath = at >= 0 ? args[at + 1] : join(dirname(fileURLToPath(import.meta.url)), "bugstore-target.json");
  const [source, output] = args.filter((a, i) => !a.startsWith("--") && (at < 0 || i !== at + 1));
  if (!source || !output || !configPath) {
    console.error("usage: prepare-blind-target.mjs <source-dir> <output-dir> [--config <json>] [--keep-comments]");
    process.exitCode = 2;
  } else {
    try {
      const { files } = await prepareTarget(source, output, JSON.parse(readFileSync(configPath, "utf8")), { keepComments });
      console.log(`${files} files written to ${output}`);
    } catch (err) {
      console.error(err.message);
      process.exitCode = 1;
    }
  }
}
