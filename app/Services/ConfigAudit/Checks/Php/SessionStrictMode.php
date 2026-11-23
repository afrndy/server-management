<?php

namespace App\Services\ConfigAudit\Checks\Php;

class SessionStrictMode extends IniHardening
{
    public function name(): string
    {
        return 'PHP Session Strict Mode';
    }

    protected function key(): string
    {
        return 'session.use_strict_mode';
    }

    protected function expectedOn(): bool
    {
        return true;
    }

    protected function deduction(): int
    {
        return 5;
    }

    protected function requiresWebSapi(): bool
    {
        return true;
    }

    protected function title(): string
    {
        return 'Enable PHP Session Strict Mode';
    }

    protected function description(): string
    {
        return 'Without strict mode PHP accepts session IDs invented by the client, which enables session-fixation attacks on applications using native sessions.';
    }

    protected function impact(): string
    {
        return 'Blocks session-fixation attacks.';
    }
}
