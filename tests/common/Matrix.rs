//! The attack matrix (`tests/security/matrix.txt`) and the `/// Covers:`
//! tags of the tests. Used by `tests/security/Matrix.rs` (the checks) and by
//! `examples/coverage.rs` (the report and the table of doc 05).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const MANIPULATIONS: [&str; 10] =
    ["OMIT", "DUP", "ORDER", "FORGE", "EQUIV", "SPOOF", "REPLAY", "MALF", "FLOOD", "LEAK"];

pub const TABLE_START: &str = "<!-- MATRIX START -->";
pub const TABLE_END: &str = "<!-- MATRIX END -->";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A test must cover it.
    Test,
    /// The manipulation makes no sense for this entry point.
    NotApplicable,
    /// Needs code that does not exist yet.
    Future,
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub entry: String,
    pub manipulation: String,
    pub status: Status,
    pub expectation: String,
}

impl Cell {
    pub fn id(&self) -> String {
        format!("{}.{}", self.entry, self.manipulation)
    }
}

/// A `/// Covers:` tag: the test `test` in `file` covers `cell`.
#[derive(Clone, Debug)]
pub struct Tag {
    pub cell: String,
    pub test: String,
    pub file: String,
}

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Reads the matrix. Every entry must list the 10 manipulations, once each,
/// in the order of `MANIPULATIONS`.
pub fn parse_matrix(text: &str) -> Result<Vec<Cell>, String> {
    let mut cells: Vec<Cell> = Vec::new();
    for (k, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.splitn(3, '|').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!("line {}: expected `CELL | status | text`", k + 1));
        }
        let (entry, manipulation) = parts[0]
            .rsplit_once('.')
            .ok_or_else(|| format!("line {}: `{}` is not ENTRY.MANIPULATION", k + 1, parts[0]))?;
        if !MANIPULATIONS.contains(&manipulation) {
            return Err(format!("line {}: unknown manipulation `{manipulation}`", k + 1));
        }
        let status = match parts[1] {
            "test" => Status::Test,
            "n/a" => Status::NotApplicable,
            "future" => Status::Future,
            other => return Err(format!("line {}: unknown status `{other}`", k + 1)),
        };
        if parts[2].is_empty() {
            return Err(format!("line {}: the expectation is empty", k + 1));
        }
        cells.push(Cell {
            entry: entry.to_string(),
            manipulation: manipulation.to_string(),
            status,
            expectation: parts[2].to_string(),
        });
    }
    for entry in entries(&cells) {
        let got: Vec<&str> = cells.iter().filter(|c| c.entry == entry).map(|c| c.manipulation.as_str()).collect();
        if got != MANIPULATIONS {
            return Err(format!("{entry}: manipulations {got:?}, expected {MANIPULATIONS:?} in this order"));
        }
    }
    Ok(cells)
}

/// The entry points, in the order of the file.
pub fn entries(cells: &[Cell]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in cells {
        if !out.contains(&c.entry) {
            out.push(c.entry.clone());
        }
    }
    out
}

pub fn read_matrix() -> Result<Vec<Cell>, String> {
    let path = root().join("tests/security/matrix.txt");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_matrix(&text)
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read) = fs::read_dir(dir) else { return };
    let mut items: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Every `/// Covers: A.B, C.D.` line under `tests/`, with the name of the
/// function it documents (the next `fn`).
pub fn collect_tags() -> Result<Vec<Tag>, String> {
    let mut files = Vec::new();
    rust_files(&root().join("tests"), &mut files);
    let mut tags = Vec::new();
    for path in files {
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = path.strip_prefix(root()).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let lines: Vec<&str> = text.lines().collect();
        for (k, line) in lines.iter().enumerate() {
            let Some(list) = line.trim_start().strip_prefix("/// Covers:") else { continue };
            let test = lines[k + 1..]
                .iter()
                .map(|l| l.trim_start())
                .find(|l| l.starts_with("fn ") || l.starts_with("pub fn "))
                .and_then(|l| l.split("fn ").nth(1))
                .and_then(|l| l.split(['(', '<']).next())
                .ok_or_else(|| format!("{file}:{}: a Covers line with no function after it", k + 1))?;
            for cell in list.trim().trim_end_matches('.').split(',').map(str::trim).filter(|c| !c.is_empty()) {
                tags.push(Tag { cell: cell.to_string(), test: test.to_string(), file: file.clone() });
            }
        }
    }
    Ok(tags)
}

/// Problems with the tags: unknown cells, or cells that do not want a test.
pub fn check_tags(cells: &[Cell], tags: &[Tag]) -> Vec<String> {
    let by_id: BTreeMap<String, &Cell> = cells.iter().map(|c| (c.id(), c)).collect();
    let mut problems = Vec::new();
    for t in tags {
        match by_id.get(&t.cell) {
            None => problems.push(format!("{} ({}): unknown cell {}", t.test, t.file, t.cell)),
            Some(c) if c.status != Status::Test => {
                problems.push(format!("{} ({}): cell {} is marked {:?}", t.test, t.file, t.cell, c.status))
            }
            _ => {}
        }
    }
    problems
}

/// For each cell, the tests that cover it.
pub fn coverage<'a>(cells: &[Cell], tags: &'a [Tag]) -> BTreeMap<String, Vec<&'a Tag>> {
    let mut map: BTreeMap<String, Vec<&Tag>> = cells.iter().map(|c| (c.id(), Vec::new())).collect();
    for t in tags {
        if let Some(v) = map.get_mut(&t.cell) {
            v.push(t);
        }
    }
    map
}

fn layer(entry: &str) -> &'static str {
    match entry.split('-').next().unwrap_or("") {
        "PR" => "Primitivas",
        "CH" => "Canales",
        "BC" => "Broadcast fiable",
        "AV" => "AVSS",
        "AG" => "Consenso",
        "NET" => "Red",
        "DKG" => "DKG",
        _ => "Codificación",
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The HTML block of doc 05 between `TABLE_START` and `TABLE_END`: the grid,
/// the totals and the list of open cells.
pub fn render_html(cells: &[Cell], tags: &[Tag]) -> String {
    let cov = coverage(cells, tags);
    let by_id: BTreeMap<String, &Cell> = cells.iter().map(|c| (c.id(), c)).collect();
    let mut h = String::new();
    h.push_str("<table class=\"mx\">\n<tr><th>Punto de entrada</th>");
    for m in MANIPULATIONS {
        h.push_str(&format!("<th>{m}</th>"));
    }
    h.push_str("</tr>\n");
    let mut last_layer = "";
    for entry in entries(cells) {
        let l = layer(&entry);
        if l != last_layer {
            h.push_str(&format!("<tr><td class=\"ly\" colspan=\"11\">{l}</td></tr>\n"));
            last_layer = l;
        }
        h.push_str(&format!("<tr><td><code>{entry}</code></td>"));
        for m in MANIPULATIONS {
            let id = format!("{entry}.{m}");
            let c = by_id[&id];
            let n = cov[&id].len();
            let (class, text) = match c.status {
                Status::NotApplicable => ("na", "&middot;".to_string()),
                Status::Future => ("fu", "fut".to_string()),
                Status::Test if n == 0 => ("op", "0".to_string()),
                Status::Test => ("ok", n.to_string()),
            };
            h.push_str(&format!("<td class=\"{class}\" title=\"{}\">{text}</td>", escape(&c.expectation)));
        }
        h.push_str("</tr>\n");
    }
    h.push_str("</table>\n");

    let count = |f: &dyn Fn(&Cell) -> bool| cells.iter().filter(|c| f(c)).count();
    let wanted = count(&|c| c.status == Status::Test);
    let covered = count(&|c| c.status == Status::Test && !cov[&c.id()].is_empty());
    let na = count(&|c| c.status == Status::NotApplicable);
    let future = count(&|c| c.status == Status::Future);
    h.push_str(&format!(
        "<p class=\"tot\"><b>{} celdas:</b> {covered} de {wanted} cubiertas por al menos un test \
         ({}&nbsp;% del total que debe tener test), {} abiertas, {na} que no aplican y {future} \
         que esperan a la codificación de bytes o a la red real. {} tests llevan etiqueta.</p>\n",
        cells.len(),
        100 * covered / wanted.max(1),
        wanted - covered,
        tags.iter().map(|t| (&t.file, &t.test)).collect::<std::collections::BTreeSet<_>>().len()
    ));

    h.push_str("<h3>Celdas abiertas (lo que falta por probar)</h3>\n");
    h.push_str("<p>El texto de cada celda sale tal cual de <code>tests/security/matrix.txt</code> (en inglés, como el código).</p>\n<table class=\"open\">\n<tr><th style=\"width:24%\">Celda</th><th>Qué debe pasar</th></tr>\n");
    let mut open = 0;
    for c in cells.iter().filter(|c| c.status == Status::Test && cov[&c.id()].is_empty()) {
        h.push_str(&format!("<tr><td><code>{}</code></td><td>{}</td></tr>\n", c.id(), escape(&c.expectation)));
        open += 1;
    }
    if open == 0 {
        h.push_str("<tr><td colspan=\"2\">Ninguna: todas las celdas que deben tener test lo tienen.</td></tr>\n");
    }
    h.push_str("</table>\n");
    h
}

/// Replaces the block between the markers of `doc` with `block`.
pub fn splice(doc: &str, block: &str) -> Result<String, String> {
    let a = doc.find(TABLE_START).ok_or("doc 05 has no MATRIX START marker")? + TABLE_START.len();
    let b = doc.find(TABLE_END).ok_or("doc 05 has no MATRIX END marker")?;
    Ok(format!("{}\n{}{}", &doc[..a], block, &doc[b..]))
}

pub fn doc_path() -> PathBuf {
    root().join("docs/05_seguridad.html")
}
