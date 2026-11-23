<?php

namespace App\Services\ConfigAudit\Checks\Php;

class RemoteInclude extends IniHardening
{
    public function name(): string
    {
        return 'PHP Remote File Inclusion';
    }

    protected function key(): string
    {
        return 'allow_url_include';
    }

    protected function expectedOn(): bool
    {
        return false;
    }

    protected function deduction(): int
    {
        return 15;
    }

    protected function severity(): string
    {
        return 'critical';
    }

    protected function title(): string
    {
        return 'Disable allow_url_include';
    }

    protected function description(): string
    {
        return 'allow_url_include lets include/require load code from URLs. Any file-inclusion bug in the application then becomes remote code execution.';
    }

    protected function impact(): string
    {
        return 'Turns a whole class of remote-code-execution attacks into harmless errors.';
    }
}
