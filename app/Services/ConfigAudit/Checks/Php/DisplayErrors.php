<?php

namespace App\Services\ConfigAudit\Checks\Php;

class DisplayErrors extends IniHardening
{
    public function name(): string
    {
        return 'PHP Error Display';
    }

    protected function key(): string
    {
        return 'display_errors';
    }

    protected function expectedOn(): bool
    {
        return false;
    }

    protected function deduction(): int
    {
        return 10;
    }

    protected function requiresWebSapi(): bool
    {
        return true;
    }

    protected function title(): string
    {
        return 'Turn Off display_errors in Production';
    }

    protected function description(): string
    {
        return 'PHP prints errors, warnings and stack traces into web pages. These leak file paths, SQL queries and sometimes credentials to visitors.';
    }

    protected function impact(): string
    {
        return 'Stops information leaks through error pages; errors still go to the log.';
    }
}
