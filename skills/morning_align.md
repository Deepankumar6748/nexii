# Skill: Morning Alignment (`morning_align`)

## Purpose
Orient the user at the start of the workday using deterministic task state, due reminders, and live GitHub repository snapshots—keeping the briefing crisp enough to hear aloud in under 25 seconds.

## Procedure
1. Read `tasks` with status `today`, `in_progress`, or overdue `due_at`.
2. Read live `project_snapshots` (branch, dirty file count, latest commit) for active repos.
3. Summarize top priorities in 3 short bullet points, highlighting any dirty/uncommitted branch left over from yesterday.
4. Ask the user to confirm their **Top 1–3 Focus Targets** and offer to start a 45-minute focus sprint on the first one.
