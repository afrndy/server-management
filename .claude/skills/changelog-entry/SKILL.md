---
name: changelog-entry
description: Write a CHANGELOG.md entry for the latest work from git history and the working tree. Use when the user asks to update, add to or record something in the changelog.
disable-model-invocation: true
---

# Changelog entry

`CHANGELOG.md` is written by hand, in Indonesian, newest section last.

## Steps

1. Read the top of `CHANGELOG.md` (intro, status line, table of contents) and the last two numbered sections to copy their format exactly.
2. Collect the change: `git log --oneline -10`, `git status --short`, `git diff` for uncommitted work.
3. Ask the user only if it is unclear whether the work is committed. If it is, use the short commit hash in the heading, like `## 16. Judul (\`abc1234\`)`. If not committed yet, leave the hash out.
4. Add a numbered section before `## Cara menjalankan`:
   - Short title.
   - Bullets: what changed, why (cause and fix when it is a bug), proof (tests or real server run).
   - Plain Indonesian, short sentences, no marketing words.
5. Update the table of contents numbering and anchor links.
6. Update the **Status akhir** line with the real test count from `php artisan test --compact`. Do not guess the number.
7. If the work finishes an item in "Rencana berikutnya" or "Hal yang belum diuji", move or edit that line.

Do not commit. Show the diff of `CHANGELOG.md` when done.
