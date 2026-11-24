<?php

namespace Tests\Unit\Services;

use App\Services\PrivilegedCommandRunner;
use Mockery;
use Mockery\Adapter\Phpunit\MockeryPHPUnitIntegration;
use Mockery\MockInterface;
use phpseclib4\Net\SSH2;
use PHPUnit\Framework\TestCase;

class PrivilegedCommandRunnerTest extends TestCase
{
    use MockeryPHPUnitIntegration;

    protected const MARKER = PrivilegedCommandRunner::MARKER_PREFIX.'n0nce';

    protected const SUDO_PROMPT = PrivilegedCommandRunner::SUDO_PROMPT_PREFIX.'n0nce] sudo password:';

    protected function runner(): PrivilegedCommandRunner
    {
        return new class extends PrivilegedCommandRunner
        {
            protected function nonce(): string
            {
                return 'n0nce';
            }
        };
    }

    /**
     * SSH session double: PTY is opened and always closed again, and the
     * remote side "prints" the given chunks in order, then the channel ends.
     *
     * @param  array<int, string>  $chunks
     */
    protected function sshPrinting(array $chunks, ?string &$executedCommand = null): SSH2&MockInterface
    {
        $ssh = Mockery::mock(SSH2::class);
        $ssh->shouldReceive('enablePTY')->once();
        $ssh->shouldReceive('disablePTY')->once();
        $ssh->shouldReceive('exec')->once()->andReturnUsing(function (string $command) use (&$executedCommand) {
            $executedCommand = $command;

            return null;
        });
        $ssh->shouldReceive('read')->andReturn(...[...$chunks, '']);

        return $ssh;
    }

    public function test_sudo_types_password_into_prompt_and_returns_command_output(): void
    {
        $ssh = $this->sshPrinting([self::SUDO_PROMPT, "\r\n".self::MARKER."\r\n", "0\r\n"], $executedCommand);
        $ssh->shouldReceive('write')->once()->with("s3cret\n", SSH2::CHANNEL_EXEC);

        $result = $this->runner()->run($ssh, 'sudo', 'id -u', 's3cret');

        $this->assertSame(['output' => '0', 'authenticated' => true], $result);
        $this->assertStringNotContainsString('s3cret', $executedCommand);
        $this->assertStringContainsString("sudo -p '".self::SUDO_PROMPT."' -- sh -c 'echo ".self::MARKER."; id -u'", $executedCommand);
    }

    public function test_su_and_sudo_are_started_by_absolute_path_with_a_clean_environment(): void
    {
        $ssh = $this->sshPrinting(['Password: ', "\r\n".self::MARKER."\r\n0\r\n"], $executedCommand);
        $ssh->shouldReceive('write')->once();

        $this->runner()->run($ssh, 'su', 'id -u', 'rootpw');

        // A shell function or alias named su in the login account's shell is not consulted for a path.
        $this->assertStringStartsWith('/usr/bin/env -i LC_ALL=C PATH=', $executedCommand);
        $this->assertStringContainsString(" su root -c 'echo ".self::MARKER."; id -u' 2>&1 | cat", $executedCommand);
    }

    public function test_sudo_rs_prompt_remainder_and_asterisk_feedback_are_removed_from_output(): void
    {
        $ssh = $this->sshPrinting([
            '[sudo: '.self::SUDO_PROMPT,
            "] Password: ******\x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\r\n".self::MARKER."\r\n",
            "not_found\r\n",
        ]);
        $ssh->shouldReceive('write')->once();

        $result = $this->runner()->run($ssh, 'sudo', 'ls /var/log/none', 's3cret');

        $this->assertSame(['output' => 'not_found', 'authenticated' => true], $result);
    }

    public function test_first_output_line_is_kept(): void
    {
        $ssh = $this->sshPrinting([self::SUDO_PROMPT, "\r\n".self::MARKER."\r\nuid=0(root)\r\n", "second\r\n"]);
        $ssh->shouldReceive('write')->once();

        $result = $this->runner()->run($ssh, 'sudo', 'id', 's3cret');

        $this->assertSame("uid=0(root)\nsecond", $result['output']);
    }

    public function test_sudo_reports_failure_when_prompt_appears_again_after_wrong_password(): void
    {
        $ssh = $this->sshPrinting([
            self::SUDO_PROMPT,
            "\r\nSorry, try again.\r\n".self::SUDO_PROMPT,
        ]);
        $ssh->shouldReceive('write')->once();

        $result = $this->runner()->run($ssh, 'sudo', 'id -u', 'wrong');

        $this->assertFalse($result['authenticated']);
    }

    public function test_passwordless_sudo_uses_non_interactive_mode_and_never_writes(): void
    {
        $ssh = $this->sshPrinting(["sudo: a password is required\r\n"], $executedCommand);
        $ssh->shouldNotReceive('write');

        $result = $this->runner()->run($ssh, 'sudo', 'id -u', null);

        $this->assertFalse($result['authenticated']);
        $this->assertStringContainsString('sudo -n --', $executedCommand);
    }

    public function test_su_reports_failure_when_the_command_never_starts(): void
    {
        $ssh = $this->sshPrinting(['Password: ', "\r\nsu: Authentication failure\r\n"]);
        $ssh->shouldReceive('write')->once()->with("rootpw\n", SSH2::CHANNEL_EXEC);

        $result = $this->runner()->run($ssh, 'su', 'id -u', 'rootpw');

        $this->assertFalse($result['authenticated']);
    }

    public function test_password_echoed_by_remote_terminal_is_masked_in_output(): void
    {
        $ssh = $this->sshPrinting([self::SUDO_PROMPT, "\r\n".self::MARKER."\r\ns3cret\r\nStatus: active\r\n"]);
        $ssh->shouldReceive('write')->once();

        $result = $this->runner()->run($ssh, 'sudo', 'ufw status', 's3cret');

        $this->assertSame("[hidden]\nStatus: active", $result['output']);
    }

    public function test_prompt_text_inside_command_output_is_kept_as_output(): void
    {
        // An attacker logged a failed SSH login with a user name that looks like a sudo prompt.
        $logLine = 'Invalid user [server-mgmt] sudo password: from 203.0.113.9 port 4711';
        $ssh = $this->sshPrinting([self::MARKER."\r\n", "{$logLine}\r\nAccepted password for deploy\r\n"]);
        $ssh->shouldNotReceive('write');

        $result = $this->runner()->run($ssh, 'sudo', 'tail -n 400 /var/log/auth.log', null);

        $this->assertTrue($result['authenticated']);
        $this->assertSame("{$logLine}\nAccepted password for deploy", $result['output']);
    }

    public function test_password_prompt_text_after_su_started_is_never_answered(): void
    {
        $ssh = $this->sshPrinting(['Password: ', "\r\n".self::MARKER."\r\n", "Enter password: \r\ndone\r\n"]);
        $ssh->shouldReceive('write')->once()->with("rootpw\n", SSH2::CHANNEL_EXEC);

        $result = $this->runner()->run($ssh, 'su', 'cat /var/log/syslog', 'rootpw');

        $this->assertTrue($result['authenticated']);
        $this->assertSame("Enter password: \ndone", $result['output']);
    }

    public function test_sudo_prompt_and_start_marker_are_different_on_every_call(): void
    {
        $runner = new PrivilegedCommandRunner;

        $runner->run($this->sshPrinting(["sudo: a password is required\r\n"], $first), 'sudo', 'id -u', 'x');
        $runner->run($this->sshPrinting(["sudo: a password is required\r\n"], $second), 'sudo', 'id -u', 'x');

        $this->assertNotSame($first, $second);
        $this->assertStringNotContainsString("'[server-mgmt] sudo password:'", $first);
    }

    public function test_quote_escapes_single_quotes_for_posix_shell(): void
    {
        $this->assertSame("'it'\\''s'", PrivilegedCommandRunner::quote("it's"));
    }
}
