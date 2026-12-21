//! Coverage of the attack matrix by the tests.
//!
//! `cargo run --example coverage`            prints the open cells per layer
//! `cargo run --example coverage -- --write` also rewrites the table of
//!                                           docs/05_seguridad.html
#![allow(non_snake_case)]

#[path = "../tests/common/Matrix.rs"]
mod Matrix;

use Matrix::*;

fn main() -> Result<(), String> {
    let cells = read_matrix()?;
    let tags = collect_tags()?;
    let problems = check_tags(&cells, &tags);
    for p in &problems {
        eprintln!("tag problem: {p}");
    }
    let cov = coverage(&cells, &tags);

    let mut covered = 0;
    let mut open = Vec::new();
    for c in cells.iter().filter(|c| c.status == Status::Test) {
        if cov[&c.id()].is_empty() {
            open.push(c);
        } else {
            covered += 1;
        }
    }
    println!("{} entry points x {} manipulations = {} cells", entries(&cells).len(), MANIPULATIONS.len(), cells.len());
    println!(
        "  want a test: {}   covered: {covered}   open: {}",
        cells.iter().filter(|c| c.status == Status::Test).count(),
        open.len()
    );
    println!("  n/a: {}", cells.iter().filter(|c| c.status == Status::NotApplicable).count());
    println!("  future: {}", cells.iter().filter(|c| c.status == Status::Future).count());
    println!("\nOpen cells:");
    for c in &open {
        println!("  {:<18} {}", c.id(), c.expectation);
    }

    if std::env::args().any(|a| a == "--write") {
        let path = doc_path();
        let doc = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        let new = splice(&doc, &render_html(&cells, &tags))?;
        std::fs::write(&path, new).map_err(|e| e.to_string())?;
        println!("\nwritten: {}", path.display());
    }
    if problems.is_empty() { Ok(()) } else { Err(format!("{} tag problems", problems.len())) }
}
