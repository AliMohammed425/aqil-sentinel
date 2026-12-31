// Restricted read-only projection of XCCDF 1.2 TestResult. Never render XML.
const NS = "http://checklists.nist.gov/xccdf/1.2";
const outcomes = new Set([
  "pass",
  "fail",
  "error",
  "unknown",
  "notapplicable",
  "notchecked",
  "notselected",
  "informational",
  "fixed",
]);
const limit = 8 * 1024 * 1024;
function check(condition, message) {
  if (!condition) throw new Error(message);
}
function children(node, name) {
  return Array.from(node.children).filter(
    (c) => c.namespaceURI === NS && c.localName === name,
  );
}
function one(node, name, optional = false) {
  const list = children(node, name);
  check(
    list.length === 1 || (optional && list.length === 0),
    "Expected a single " + name + " element.",
  );
  return list[0];
}
function plain(node) {
  check(!node || !node.children.length, "Unexpected markup in a result field.");
  return node?.textContent.trim() || "";
}
function field(value) {
  const result = value?.trim() || "";
  check(
    result.length <= 512 && !/[\u202a-\u202e\u2066-\u2069]/u.test(result),
    "Unsafe or oversized report field.",
  );
  return result;
}

export async function readReport(file) {
  check(
    file.size > 0 && file.size <= limit,
    "Choose a nonempty XML file up to 8 MiB.",
  );
  const bytes = await file.arrayBuffer();
  let xml;
  try {
    xml = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw Error("Expected UTF-8 XML.");
  }
  check(
    !/<!DOCTYPE|<!ENTITY|<\?(?!xml\s)|\x00/i.test(xml),
    "Document types, processing instructions and entities are unsupported.",
  );
  const doc = new DOMParser().parseFromString(xml, "application/xml");
  let root = doc.documentElement;
  const arf = "http://scap.nist.gov/schema/asset-reporting-format/1.1";
  let container = null;
  if (
    root.namespaceURI === arf &&
    root.localName === "asset-report-collection"
  ) {
    const matches = Array.from(
      root.getElementsByTagNameNS(NS, "TestResult"),
    ).filter((test) => {
      const parent = test.parentElement;
      const content =
        parent?.namespaceURI === NS && parent.localName === "Benchmark"
          ? parent.parentElement
          : parent;
      const report = content?.parentElement;
      const reports = report?.parentElement;
      return (
        content?.namespaceURI === arf &&
        content.localName === "content" &&
        report?.namespaceURI === arf &&
        report.localName === "report" &&
        reports?.namespaceURI === arf &&
        reports.localName === "reports" &&
        reports.parentElement === root
      );
    });
    check(
      matches.length === 1,
      "Expected one XCCDF result in ARF report content.",
    );
    const test = matches[0];
    root = test.parentElement.namespaceURI === NS ? test.parentElement : test;
    container = {
      format: "ARF 1.1",
      reportId: field(root.parentElement.parentElement.getAttribute("id")),
    };
  }
  check(
    !doc.doctype &&
      !doc.querySelector("parsererror") &&
      root.namespaceURI === NS &&
      ["Benchmark", "TestResult"].includes(root.localName),
    "Expected XCCDF 1.2 Benchmark or TestResult XML.",
  );
  const embedded = root.localName === "Benchmark";
  const test = embedded ? one(root, "TestResult") : root;
  const link = one(test, "benchmark", true);
  const version = field(test.getAttribute("version"));
  const declared = embedded ? field(plain(one(root, "version", true))) : "";
  check(
    !version || !declared || version === declared,
    "Conflicting benchmark versions.",
  );
  const benchmark = field(
    embedded ? root.getAttribute("id") : link?.getAttribute("id"),
  );
  if (embedded && link?.hasAttribute("id"))
    check(
      benchmark === link.getAttribute("id"),
      "Conflicting benchmark identifiers.",
    );
  const profile = field(one(test, "profile", true)?.getAttribute("idref"));
  const target = field(plain(one(test, "target")));
  const nodes = children(test, "rule-result");
  check(
    nodes.length > 0 && nodes.length <= 10000,
    "Expected between 1 and 10,000 rule results.",
  );
  const rows = nodes.map((node) => {
    const id = field(node.getAttribute("idref"));
    check(id, "Rule identifier is missing.");
    const raw = field(plain(one(node, "result")));
    const overridden = children(node, "override").length > 0;
    const status = overridden
      ? "overridden"
      : outcomes.has(raw)
        ? raw
        : "unknown";
    return { id, raw, status };
  });
  const counts = new Map();
  for (const row of rows) counts.set(row.id, (counts.get(row.id) || 0) + 1);
  for (const row of rows)
    if (counts.get(row.id) > 1) row.status = "multiple instances";
  return {
    sha256: await sha256(bytes),
    container,
    resultId: field(test.getAttribute("id")),
    benchmark,
    version: version || declared,
    profile,
    target,
    system: field(test.getAttribute("test-system")),
    finished: field(test.getAttribute("end-time")),
    rows,
  };
}

export function compareReports(first, last) {
  const missing = ["benchmark", "version", "profile", "target"].filter(
    (k) => !first[k] || !last[k] || first[k] !== last[k],
  );
  if (missing.length)
    return {
      blocked: "Missing or mismatched " + missing.join(", ") + ".",
      rows: [],
    };
  const before = new Map(first.rows.map((row) => [row.id, row.status]));
  const after = new Map(last.rows.map((row) => [row.id, row.status]));
  const rows = [];
  for (const id of new Set([...before.keys(), ...after.keys()])) {
    const previous = before.get(id) || "missing";
    const current = after.get(id) || "missing";
    if (previous !== current || current !== "pass")
      rows.push({ id, previous, current });
  }
  return { blocked: null, rows };
}

export async function sha256(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}
