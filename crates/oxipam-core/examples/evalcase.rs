//! Run the stack evaluator on cases from standard input, one per line, and
//! print what it computes. The Lean model (`lean/Main.lean`) reads the same
//! cases and must print the same lines.

use oxipam_core::model::Case;
use std::io::{self, BufRead, Write};

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match Case::parse(&line) {
            Some(c) => writeln!(out, "{}", c.run())?,
            None => writeln!(out, "E bad case")?,
        }
    }
    Ok(())
}
