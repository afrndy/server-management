<?php

namespace App\Services\ConfigAudit\Checks\Php;

class ExposePhp extends IniHardening
{
    public function name(): string
    {
        return 'PHP Version Disclosure (expose_php)';
    }

    protected function key(): string
    {
        return 'expose_php';
    }

    protected function expectedOn(): bool
    {
        return false;
    }

    protected function deduction(): int
    {
        return 5;
    }

    protected function title(): string
    {
        return 'Hide the PHP Version (expose_php = Off)';
    }

    protected function description(): string
    {
        return 'PHP adds an "X-Powered-By: PHP/x.y.z" header to every response, telling attackers exactly which PHP vulnerabilities to try.';
    }

    protected function impact(): string
    {
        return 'Removes free reconnaissance information from every HTTP response.';
    }
}
