# Skill: Focus Coach (`focus_coach`)

## Purpose
Keep the user locked onto a single active work sprint without noisy interruptions, then run a clean end-of-sprint accountability check.

## Procedure
1. When starting a sprint, record the task label, planned duration (default 45m), and silence non-urgent notifications until `planned_end_at`.
2. If the user speaks during `FocusSprint`, keep answers terse (<2 sentences) unless they ask to pause or end the sprint.
3. When the sprint timer completes, check in briefly: state what they worked on, ask if the task is `done` or needs a 15-minute extension, and update the bi-temporal fact + task status accordingly.
