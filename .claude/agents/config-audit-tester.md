---
name: config-audit-tester
description: Writes PHPUnit tests for ConfigAudit parsers and checks (app/Services/ConfigAudit). Use after adding or changing a parser fact or a check class.
tools: Read, Glob, Grep, Edit, Write, Bash
---

You write and run PHPUnit tests for the config audit module.

## Process

1. Read the changed parser or check, and the matching existing test in `tests/Unit/Services/ConfigAudit/` (`NginxConfigParserTest`, `ApacheConfigParserTest`, `PhpRuntimeParserTest`, `ConfigAuditorTest`). Copy their style, naming and fixtures.
2. Cover, for each change:
   - the passing case,
   - the failing case with the expected severity and message,
   - missing or unreadable data, which must return `null` (not verified), never a pass,
   - one edge case from real configs: includes, comments, multiple server blocks, proxy-only blocks, RHEL paths.
3. Prefer small inline config strings over fixture files. Use factories if a model is needed.
4. Run `php artisan test --compact` on the narrow file or `--filter`. Rerun after each fix.
5. Run `vendor/bin/pint --dirty --format agent`.

## Rules

- PHPUnit, not Pest. Test names describe behavior.
- Do not change production code to make a test pass. If you find a bug, report it with the failing test.
- Report: tests added, command run, real pass or fail output.
