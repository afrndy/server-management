<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Parsers\PhpRuntimeParser;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Base for php.ini rules that require one directive to be on or off.
 */
abstract class IniHardening extends ConfigCheck
{
    abstract protected function key(): string;

    /**
     * The safe state of the directive.
     */
    abstract protected function expectedOn(): bool;

    abstract protected function deduction(): int;

    /**
     * @return 'warning'|'critical'
     */
    protected function severity(): string
    {
        return 'warning';
    }

    abstract protected function title(): string;

    abstract protected function description(): string;

    abstract protected function impact(): string;

    /**
     * Some directives only matter for web requests, so a CLI-only reading proves nothing.
     */
    protected function requiresWebSapi(): bool
    {
        return false;
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function reference(): array
    {
        return Reference::link('OWASP PHP Configuration Cheat Sheet', Reference::OWASP_PHP_URL);
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $ini = (array) ($facts->php['ini'] ?? []);

        if (empty($facts->php['installed']) || ! array_key_exists($this->key(), $ini)) {
            return null;
        }
        if ($this->requiresWebSapi() && $facts->phpIniSource() === 'cli') {
            return null;
        }

        $value = (string) $ini[$this->key()];
        $display = $value === '' ? 'Off' : $value;
        $isSafe = PhpRuntimeParser::isOn($value) === $this->expectedOn();
        $source = $facts->phpIniSource() === 'cli' ? ' (read from PHP CLI; the web SAPI may differ)' : '';

        if ($isSafe) {
            return $this->passed("{$this->key()} = {$display}{$source}.");
        }

        $expected = $this->expectedOn() ? 'On' : 'Off';

        return $this->failed($this->severity(), $this->deduction(), "{$this->key()} = {$display}{$source}.", $this->recommendation(
            'php',
            $this->severity(),
            $this->title(),
            $this->description(),
            "{$this->key()} = {$display}",
            "{$this->key()} = {$expected}",
            $this->impact(),
            $facts->phpIniSetCommand($this->key(), $expected),
        ));
    }
}
