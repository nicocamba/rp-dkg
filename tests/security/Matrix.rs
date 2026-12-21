//! The attack matrix itself: it is well formed, every tag names a real
//! cell, and doc 05 shows the current state. Open cells (no test yet) do not
//! fail: they are the to-do list, printed by `cargo run --example coverage`.

use crate::common::Matrix::*;

#[test]
fn every_entry_lists_the_ten_manipulations() {
    let cells = read_matrix().unwrap_or_else(|e| panic!("matrix.txt: {e}"));
    assert_eq!(cells.len(), entries(&cells).len() * MANIPULATIONS.len());
}

#[test]
fn every_tag_names_a_cell_that_wants_a_test() {
    let cells = read_matrix().unwrap();
    let tags = collect_tags().unwrap();
    assert!(!tags.is_empty());
    let problems = check_tags(&cells, &tags);
    assert!(problems.is_empty(), "wrong Covers tags:\n{}", problems.join("\n"));
}

#[test]
fn doc_05_shows_the_current_matrix() {
    let cells = read_matrix().unwrap();
    let tags = collect_tags().unwrap();
    // The design documents (Spanish) live outside the public repository:
    // without them there is nothing to keep in sync.
    let Ok(doc) = std::fs::read_to_string(doc_path()) else {
        eprintln!("doc 05 not found: skipped");
        return;
    };
    let expected = splice(&doc, &render_html(&cells, &tags)).unwrap();
    assert!(
        doc.replace("\r\n", "\n") == expected.replace("\r\n", "\n"),
        "doc 05 is out of date: run `cargo run --example coverage -- --write` and rebuild the PDFs"
    );
}
