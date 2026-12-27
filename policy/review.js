function symbols(path, text) {
  const out = []
  const lines = text.split("\n")
  for (let i = 0; i < lines.length && out.length < 200; i++) {
    const line = lines[i]
    const blood = line.match(/^\s*(pub\s+)?(fn|struct|enum|service|layer)\s+([A-Za-z_][A-Za-z0-9_.]*)/)
    if (blood) {
      out.push({ path: path, line: i + 1, kind: blood[2], name: blood[3] })
      continue
    }
    const js = line.match(/^\s*(export\s+)?(async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)/)
    if (js) {
      out.push({ path: path, line: i + 1, kind: "function", name: js[3] })
      continue
    }
    const py = line.match(/^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)/)
    if (py) out.push({ path: path, line: i + 1, kind: "def", name: py[1] })
  }
  return { symbols: out, executed: false }
}

function callers(name, path, text) {
  const hits = []
  const lines = text.split("\n")
  for (let i = 0; i < lines.length && hits.length < 50; i++) {
    if (lines[i].indexOf(name) >= 0) hits.push({ path: path, line: i + 1, excerpt: lines[i].slice(0, 160) })
  }
  return { callers: hits, executed: false }
}

function lint_text(path, text) {
  const findings = []
  const lines = text.split("\n")
  for (let i = 0; i < lines.length && findings.length < 50; i++) {
    if (lines[i].indexOf("\t") >= 0) findings.push({ path: path, line: i + 1, message: "tab character" })
    if (lines[i].length > 120) findings.push({ path: path, line: i + 1, message: "line longer than 120" })
  }
  return { diagnostics: findings, executed: false, note: "Text-only review; the bridge never executes workspace files." }
}

if (MODE === "symbols") symbols(PATH, TEXT)
else if (MODE === "callers") callers(NAME, PATH, TEXT)
else lint_text(PATH, TEXT)
