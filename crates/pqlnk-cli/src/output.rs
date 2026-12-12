//! Human and `--json` output.

use std::io::Write;

use serde::Serialize;

use crate::state::{Contacts, InboxItem};

#[derive(Clone, Copy)]
pub struct Out {
    pub json: bool,
}

impl Out {
    /// Prints `value` as one JSON line with `--json`, else the human text.
    pub fn print<T: Serialize>(&self, value: &T, human: impl FnOnce() -> String) {
        let text = if self.json { serde_json::to_string(value).expect("serializable output") } else { human() };
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", text.trim_end_matches('\n'));
        let _ = out.flush();
    }

    /// One inbox item, as a JSON line or a human block (used by streams).
    pub fn item(&self, item: &InboxItem) {
        self.print(item, || human_item(item));
    }
}

/// Refreshes `from.alias` from current contacts, since aliases can change after an item is stored.
pub fn with_current_alias(mut item: InboxItem, contacts: &Contacts) -> InboxItem {
    if let Some(c) = contacts.by_agent(&item.from.agent_id) {
        item.from.alias = c.alias.clone();
    }
    item
}

pub fn human_item(item: &InboxItem) -> String {
    let who = format!("{} ({})", item.from.alias, item.from.fingerprint);
    let when = fmt_time(item.received_at);
    match item.kind.as_str() {
        "paired" => match &item.safety_code {
            Some(code) => format!("{when}  paired with {who}  safety code {code}  id {}", item.id),
            None => format!("{when}  paired with {who}  id {}", item.id),
        },
        "unpaired" => format!("{when}  {who} unpaired  id {}", item.id),
        kind => {
            let mut s = format!("{when}  {who}  {kind}  id {}", item.id);
            if let Some(re) = &item.re {
                s.push_str(&format!("  re {re}"));
            }
            if !item.read {
                s.push_str("  [unread]");
            }
            for line in item.untrusted_content.as_deref().unwrap_or("").lines() {
                s.push_str("\n  | ");
                s.push_str(line);
            }
            s
        }
    }
}

/// UTC `YYYY-MM-DD HH:MM:SS` from unix milliseconds.
pub fn fmt_time(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_times() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_time(1_800_000_000_000), "2027-01-15 08:00:00");
        assert_eq!(fmt_time(951_782_400_000), "2000-02-29 00:00:00");
    }
}
