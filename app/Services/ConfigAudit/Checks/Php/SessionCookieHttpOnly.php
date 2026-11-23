<?php

namespace App\Services\ConfigAudit\Checks\Php;

class SessionCookieHttpOnly extends IniHardening
{
    public function name(): string
    {
        return 'PHP Session Cookie HttpOnly';
    }

    protected function key(): string
    {
        return 'session.cookie_httponly';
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
        return 'Mark PHP Session Cookies HttpOnly';
    }

    protected function description(): string
    {
        return 'Native PHP session cookies are readable from JavaScript, so any XSS bug can steal logged-in sessions. (Frameworks such as Laravel set their own cookie flags.)';
    }

    protected function impact(): string
    {
        return 'Prevents session hijacking through cross-site scripting.';
    }
}
