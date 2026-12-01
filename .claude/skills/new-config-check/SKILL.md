---
name: new-config-check
description: Scaffold a new ConfigAudit check (class, parser fact, registration, test) in app/Services/ConfigAudit. Use when the user asks to add an audit check for Nginx, Apache, PHP, TLS or a generic web server.
disable-model-invocation: true
---

# New ConfigAudit check

Argument: what to check, for example `nginx client_max_body_size too large`.

## Steps

1. **Pick the area.** Checks live in `app/Services/ConfigAudit/Checks/{Apache,Nginx,Php,Tls,WebServer}`. Open one or two siblings in that folder first and copy their structure. `Checks/Nginx/HiddenFiles.php` is a good model for web server checks.
2. **Parser fact.** If the check needs a value the parser does not expose, add it in `app/Services/ConfigAudit/Parsers/` (`NginxConfigParser`, `ApacheConfigParser`, `PhpRuntimeParser`). Add the fact to the parsed vhost or settings array, keep key names snake_case.
3. **Check class.**
   - `name()`, `pillar()`, `evaluate(ScanFacts $facts): ?Finding`.
   - Return `null` when the data is not available (not verified, never a pass).
   - Use `$this->passed(...)` and `$this->failed($severity, $points, $message, $this->recommendation(...))`.
   - The recommendation needs title, explanation, current value, recommended value, impact and a fix command. Fix commands must also work on RHEL family (use `$facts->reloadCommand()`).
   - Point deduction is capped per category by `ServerScoringService::MAX_DEDUCTION_PER_CATEGORY`, so do not inflate points.
4. **Register** the check in `app/Services/ConfigAudit/ConfigAuditor.php` next to its siblings.
5. **Test** in `tests/Unit/Services/ConfigAudit/`. Add parser cases to the matching `*ParserTest.php` and an auditor case for pass, fail and "no data". Use `php artisan make:test --phpunit --unit` only for a brand new file.
6. Run `php artisan test --compact tests/Unit/Services/ConfigAudit`, then `vendor/bin/pint --dirty --format agent`.
7. Offer to run `/changelog-entry`.

## Rules

- Follow `CLAUDE.md`: curly braces, return types, PHPDoc over inline comments.
- UI and finding text are in English.
- Do not change dependencies.
