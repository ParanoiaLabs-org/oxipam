//! The text form of one evaluator run, shared with the Lean model
//! (`lean/Main.lean` documents the format). `tests/model/run.py` feeds the
//! same cases to both and compares the output lines.

use crate::action::{Action, Actions};
use crate::eval::{dispatch_observed, EntryKind, EvalEntry, Frozen, Outcome, Quirks, Suspended, INVALID_RETVAL};
use oxipam_proto::code::RETURN_VALUES;
use std::fmt::Write as _;
use std::num::NonZeroU32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub frozen: Frozen,
    pub quirks: Quirks,
    pub entries: Vec<EvalEntry>,
    /// Recorded values before the walk.
    pub cached: Vec<i32>,
    /// What each entry's module returns.
    pub results: Vec<i32>,
    /// What each returns when the walk is resumed after a suspension.
    pub results2: Vec<i32>,
}

fn action_from(n: i64) -> Action {
    match n {
        0 => Action::Ignore,
        -1 => Action::Ok,
        -2 => Action::Done,
        -3 => Action::Bad,
        -4 => Action::Die,
        -5 => Action::Reset,
        n if n > 0 => u32::try_from(n).ok().and_then(NonZeroU32::new).map_or(Action::Bad, Action::Jump),
        _ => Action::Bad,
    }
}

fn ints(s: &str) -> Option<Vec<i32>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    s.split(',').map(|t| t.trim().parse().ok()).collect()
}

fn join<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    v.into_iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
}

/// One evaluated entry: index, value returned, action taken.
pub type TraceEntry = (usize, i32, Action);

/// The output line for one walk.
pub fn render(outcome: &Outcome, trace: &[TraceEntry], cached: &[i32]) -> String {
    let head = match outcome {
        Outcome::Finished(s) => format!("F {s}"),
        Outcome::Incomplete(s) => format!("I {}", s.depth),
    };
    let tr = trace.iter().map(|(i, raw, a)| format!("{}:{}:{}", i, raw, a.as_i64())).collect::<Vec<_>>().join(",");
    format!("{} T {} C {}", head, tr, join(cached.iter()))
}

impl Case {
    /// The case that reproduces a walk which was observed from the start:
    /// each entry "returns" what the trace says it returned.
    pub fn from_observed(
        entries: &[EvalEntry],
        quirks: Quirks,
        frozen: Frozen,
        cached_before: &[i32],
        outcome: &Outcome,
        trace: &[TraceEntry],
    ) -> Case {
        let mut results = vec![0; entries.len()];
        for &(i, raw, _) in trace {
            results[i] = raw;
        }
        if let Outcome::Incomplete(s) = outcome {
            results[s.depth] = oxipam_proto::code::PamCode::Incomplete as i32;
        }
        Case { frozen, quirks, entries: entries.to_vec(), cached: cached_before.to_vec(), results, results2: Vec::new() }
    }

    pub fn parse(line: &str) -> Option<Case> {
        let mut parts = line.trim().split(';');
        let mut head = parts.next()?.split_whitespace();
        let frozen = match head.next()? {
            "0" => Frozen::PleaseFreeze,
            "1" => Frozen::MayBeFrozen,
            _ => Frozen::MustBeFrozen,
        };
        let quirks = Quirks { frozen_jump_is_ok: head.next()? == "1" };
        let ents = parts.next()?.trim();
        let mut entries = Vec::new();
        if !ents.is_empty() {
            for e in ents.split('|') {
                let mut f = e.split_whitespace();
                let kind = match f.next()? {
                    "m" => EntryKind::Module,
                    "s" => EntryKind::Substack,
                    _ => EntryKind::MustFail,
                };
                let level = f.next()?.parse().ok()?;
                let mut table = [Action::Bad; RETURN_VALUES];
                for (slot, t) in table.iter_mut().zip(f.next()?.split(',')) {
                    *slot = action_from(t.trim().parse().ok()?);
                }
                entries.push(EvalEntry { kind, level, actions: Actions(table) });
            }
        }
        let mut cached = ints(parts.next()?)?;
        let mut results = ints(parts.next()?)?;
        let mut results2 = ints(parts.next().unwrap_or(""))?;
        cached.resize(entries.len(), INVALID_RETVAL);
        results.resize(entries.len(), 0);
        if !results2.is_empty() {
            results2.resize(entries.len(), 0);
        }
        Some(Case { frozen, quirks, entries, cached, results, results2 })
    }

    pub fn format(&self) -> String {
        let mut s = String::new();
        let mode = match self.frozen {
            Frozen::PleaseFreeze => 0,
            Frozen::MayBeFrozen => 1,
            Frozen::MustBeFrozen => 2,
        };
        let _ = write!(s, "{} {};", mode, u8::from(self.quirks.frozen_jump_is_ok));
        let ents: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                let k = match e.kind {
                    EntryKind::Module => 'm',
                    EntryKind::MustFail => 'f',
                    EntryKind::Substack => 's',
                };
                format!("{} {} {}", k, e.level, join(e.actions.0.iter().map(|a| a.as_i64())))
            })
            .collect();
        let _ = write!(s, "{};{};{};{}", ents.join("|"), join(&self.cached), join(&self.results), join(&self.results2));
        s
    }

    fn walk(&self, cached: &mut [i32], results: &[i32], resume: Option<Suspended>) -> (String, Option<Suspended>) {
        let mut trace = Vec::new();
        let out = dispatch_observed(
            &self.entries,
            self.quirks,
            self.frozen,
            cached,
            resume,
            &mut |i| results[i],
            &mut |i, raw, action| trace.push((i, raw, action)),
        );
        let line = render(&out, &trace, cached);
        match out {
            Outcome::Finished(_) => (line, None),
            Outcome::Incomplete(s) => (line, Some(s)),
        }
    }

    /// Run the evaluator and print what the Lean model prints.
    pub fn run(&self) -> String {
        let mut cached = self.cached.clone();
        let (mut out, susp) = self.walk(&mut cached, &self.results, None);
        if let (Some(s), false) = (susp, self.results2.is_empty()) {
            let (second, _) = self.walk(&mut cached, &self.results2, Some(s));
            out.push_str(" > ");
            out.push_str(&second);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_parse_agree() {
        let c = Case {
            frozen: Frozen::MayBeFrozen,
            quirks: Quirks::DEBIAN,
            entries: vec![
                EvalEntry { kind: EntryKind::Module, level: 0, actions: Actions::required() },
                EvalEntry { kind: EntryKind::Substack, level: 0, actions: Actions::all(Action::Bad) },
                EvalEntry { kind: EntryKind::MustFail, level: 1, actions: Actions::sufficient() },
            ],
            cached: vec![-1, 0, 7],
            results: vec![0, 0, 31],
            results2: vec![],
        };
        assert_eq!(Case::parse(&c.format()), Some(c.clone()));
        assert_eq!(c.run(), "F 0 T 0:0:-1,2:6:0 C -1,0,7");
    }
}
