use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tier1Intent {
    Cancel,
    FocusPause,
    FocusResume,
    FocusEnd,
    FocusStart { mins: u32, label: String },
    Snooze { mins: u32 },
    WhatsNext,
    ProjectStatus { project: String },
    AddTask { title: String },
    MarkDone { query: String },
    RemoveTask { query: String },
    RemindIn { mins: u32, message: String },
    Undo,
    PrivacyForgetLast,
    PrivacyDeleteToday,
    CancelAllReminders,
}

struct CompiledGrammars {
    cancel: Regex,
    focus_pause: Regex,
    focus_resume: Regex,
    focus_end: Regex,
    focus_start: Regex,
    snooze: Regex,
    whats_next: Regex,
    project_status: Regex,
    add_task: Regex,
    mark_done: Regex,
    remove_task: Regex,
    remind_in: Regex,
    undo: Regex,
    forget_last: Regex,
    delete_today: Regex,
    cancel_all_reminders: Regex,
}

fn grammars() -> &'static CompiledGrammars {
    static RE: OnceLock<CompiledGrammars> = OnceLock::new();
    RE.get_or_init(|| CompiledGrammars {
        cancel: Regex::new(r"(?i)^(?:stop|cancel|never ?mind|abort|quiet)$").unwrap(),
        focus_pause: Regex::new(r"(?i)^pause focus$").unwrap(),
        focus_resume: Regex::new(r"(?i)^resume focus$").unwrap(),
        focus_end: Regex::new(r"(?i)^(?:end|finish|complete|stop) focus(?: session)?$").unwrap(),
        focus_start: Regex::new(
            r"(?i)^start (?:a )?(\d{1,3})[- ]?(?:min|mins|minute|minutes) focus(?: on (.+))?$",
        )
        .unwrap(),
        snooze: Regex::new(r"(?i)^snooze(?: for)? (\d{1,3}) (?:min|mins|minute|minutes)$").unwrap(),
        whats_next: Regex::new(
            r"(?i)^(?:what(?:'s| is) next|today(?:'s)? tasks|my tasks|list tasks)$",
        )
        .unwrap(),
        project_status: Regex::new(r"(?i)^(?:project )?status(?: of)? ([a-zA-Z0-9_.\- ]+)$")
            .unwrap(),
        add_task: Regex::new(r"(?i)^add task (.+)$").unwrap(),
        mark_done: Regex::new(r"(?i)^mark (.+?) (?:as )?done$").unwrap(),
        remove_task: Regex::new(r"(?i)^(?:remove|delete|cancel) task (.+)$").unwrap(),
        remind_in: Regex::new(
            r"(?i)^remind me in (\d{1,4}) (?:min|mins|minute|minutes) to (.+)$",
        )
        .unwrap(),
        undo: Regex::new(
            r"(?i)^undo(?: (?:that|(?:the )?last(?: (?:task|action|change|reminder|one))?))?$",
        )
        .unwrap(),
        forget_last: Regex::new(r"(?i)^forget that$").unwrap(),
        delete_today: Regex::new(r"(?i)^delete today(?:'s)? transcripts$").unwrap(),
        cancel_all_reminders: Regex::new(r"(?i)^cancel all reminders$").unwrap(),
    })
}

/// Whole-utterance deterministic parser. Any non-matching or multi-clause input
/// returns `None` so it routes cleanly to Tier-2 LLM.
pub fn parse_tier1(raw: &str, default_focus_label: &str) -> Option<Tier1Intent> {
    let trimmed = raw
        .trim()
        .trim_end_matches(['.', '!', '?'])
        .trim();
    if trimmed.is_empty() {
        return None;
    }

    let g = grammars();
    if g.cancel.is_match(trimmed) {
        return Some(Tier1Intent::Cancel);
    }
    if g.focus_pause.is_match(trimmed) {
        return Some(Tier1Intent::FocusPause);
    }
    if g.focus_resume.is_match(trimmed) {
        return Some(Tier1Intent::FocusResume);
    }
    if g.focus_end.is_match(trimmed) {
        return Some(Tier1Intent::FocusEnd);
    }
    if let Some(c) = g.focus_start.captures(trimmed) {
        let mins: u32 = c[1].parse().ok()?;
        if mins == 0 || mins > 240 {
            return None;
        }
        let label = c
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_focus_label.to_string());
        return Some(Tier1Intent::FocusStart { mins, label });
    }
    if let Some(c) = g.snooze.captures(trimmed) {
        let mins: u32 = c[1].parse().ok()?;
        if mins == 0 || mins > 180 {
            return None;
        }
        return Some(Tier1Intent::Snooze { mins });
    }
    if g.whats_next.is_match(trimmed) {
        return Some(Tier1Intent::WhatsNext);
    }
    if let Some(c) = g.project_status.captures(trimmed) {
        return Some(Tier1Intent::ProjectStatus {
            project: c[1].trim().to_string(),
        });
    }
    if let Some(c) = g.add_task.captures(trimmed) {
        return Some(Tier1Intent::AddTask {
            title: c[1].trim().to_string(),
        });
    }
    if let Some(c) = g.mark_done.captures(trimmed) {
        return Some(Tier1Intent::MarkDone {
            query: c[1].trim().to_string(),
        });
    }
    if let Some(c) = g.remove_task.captures(trimmed) {
        return Some(Tier1Intent::RemoveTask {
            query: c[1].trim().to_string(),
        });
    }
    if let Some(c) = g.remind_in.captures(trimmed) {
        let mins: u32 = c[1].parse().ok()?;
        if mins == 0 || mins > 10080 {
            return None;
        }
        return Some(Tier1Intent::RemindIn {
            mins,
            message: c[2].trim().to_string(),
        });
    }
    if g.undo.is_match(trimmed) {
        return Some(Tier1Intent::Undo);
    }
    if g.forget_last.is_match(trimmed) {
        return Some(Tier1Intent::PrivacyForgetLast);
    }
    if g.delete_today.is_match(trimmed) {
        return Some(Tier1Intent::PrivacyDeleteToday);
    }
    if g.cancel_all_reminders.is_match(trimmed) {
        return Some(Tier1Intent::CancelAllReminders);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_tier1_grammar_matches_whole_utterance_only() {
        assert_eq!(parse_tier1("Stop!", "Deep work"), Some(Tier1Intent::Cancel));
        assert_eq!(
            parse_tier1("start a 45 minute focus on NexInvo OCR", "Deep work"),
            Some(Tier1Intent::FocusStart {
                mins: 45,
                label: "NexInvo OCR".into()
            })
        );
        assert_eq!(
            parse_tier1("remind me in 15 minutes to check git push", "Deep work"),
            Some(Tier1Intent::RemindIn {
                mins: 15,
                message: "check git push".into()
            })
        );
        assert_eq!(
            parse_tier1("status of NexInvo", "Deep work"),
            Some(Tier1Intent::ProjectStatus {
                project: "NexInvo".into()
            })
        );
        assert_eq!(
            parse_tier1("mark NexInvo OCR done", "Deep work"),
            Some(Tier1Intent::MarkDone {
                query: "NexInvo OCR".into()
            })
        );
        assert_eq!(
            parse_tier1("remove task Temp Undo Test", "Deep work"),
            Some(Tier1Intent::RemoveTask {
                query: "Temp Undo Test".into()
            })
        );
        assert_eq!(
            parse_tier1("undo the last task", "Deep work"),
            Some(Tier1Intent::Undo)
        );
        // Substring safety: conversational sentences must fall through to Tier-2 LLM
        assert_eq!(
            parse_tier1("Could you maybe add task and also plan my afternoon?", "Deep work"),
            None
        );
        assert_eq!(
            parse_tier1("Don't stop until the build passes", "Deep work"),
            None
        );
    }
}
