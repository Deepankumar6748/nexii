# Skill: Project Status (`project_status`)

## Purpose
Answer project status questions using **live observed git snapshots and SQLite tasks**, never guessing unverified details.

## Procedure
1. Query `project_snapshots` for the requested repo inside `%USERPROFILE%\Documents\GitHub\`.
2. Pair the git branch, uncommitted change count, and last 3–5 commit messages with open/blocked SQLite tasks tagged to that project.
3. Present a clear 2–4 sentence spoken summary first, mentioning any pending uncommitted changes or blockers.
