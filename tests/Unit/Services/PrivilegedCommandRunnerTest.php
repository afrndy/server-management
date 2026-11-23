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

    /**
     * SSH session double: PTY is opened and always closed again, and the
     * remote side "prints" the given chunks in order.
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
        $ssh->shouldReceive('read')->andReturn(...$chunks);

        return $ssh;
    }

    public function test_sudo_types_password_into_prompt_and_returns_command_output(): void
    {
        $ssh = $this->sshPrinting([PrivilegedCommandRunner::SUDO_PROMPT, "\r\n0\r\n"], $executedCommand);
        $ssh->shouldReceive('write')->once()->with("s3cret\n", SSH2::CHANNEL_EXEC);

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'id -u', 's3cret');

        $this->assertSame(['output' => '0', 'authenticated' => true], $result);
        $this->assertStringNotContainsString('s3cret', $executedCommand);
        $this->assertStringContainsString("sudo -p '".PrivilegedCommandRunner::SUDO_PROMPT."' -- sh -c 'id -u'", $executedCommand);
    }

    public function test_sudo_rs_prompt_remainder_and_asterisk_feedback_are_removed_from_output(): void
    {
        $ssh = $this->sshPrinting([
            '[sudo: '.PrivilegedCommandRunner::SUDO_PROMPT,
            "] Password: ******\x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08\r\nnot_found\r\n",
        ]);
        $ssh->shouldReceive('write')->once();

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'ls /var/log/none', 's3cret');

        $this->assertSame(['output' => 'not_found', 'authenticated' => true], $result);
    }

    public function test_first_output_line_is_kept_when_it_is_not_prompt_residue(): void
    {
        $ssh = $this->sshPrinting([PrivilegedCommandRunner::SUDO_PROMPT, "uid=0(root)\r\nsecond\r\n"]);
        $ssh->shouldReceive('write')->once();

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'id', 's3cret');

        $this->assertSame("uid=0(root)\nsecond", $result['output']);
    }

    public function test_sudo_reports_failure_when_prompt_appears_again_after_wrong_password(): void
    {
        $ssh = $this->sshPrinting([
            PrivilegedCommandRunner::SUDO_PROMPT,
            "\r\nSorry, try again.\r\n".PrivilegedCommandRunner::SUDO_PROMPT,
        ]);
        $ssh->shouldReceive('write')->once();

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'id -u', 'wrong');

        $this->assertFalse($result['authenticated']);
    }

    public function test_passwordless_sudo_uses_non_interactive_mode_and_never_writes(): void
    {
        $ssh = $this->sshPrinting(["sudo: a password is required\r\n"], $executedCommand);
        $ssh->shouldNotReceive('write');

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'id -u', null);

        $this->assertFalse($result['authenticated']);
        $this->assertStringContainsString('sudo -n --', $executedCommand);
    }

    public function test_su_reports_failure_on_authentication_failure_message(): void
    {
        $ssh = $this->sshPrinting(['Password: ', "\r\nsu: Authentication failure\r\n"], $executedCommand);
        $ssh->shouldReceive('write')->once()->with("rootpw\n", SSH2::CHANNEL_EXEC);

        $result = (new PrivilegedCommandRunner)->run($ssh, 'su', 'id -u', 'rootpw');

        $this->assertFalse($result['authenticated']);
        $this->assertStringStartsWith('LC_ALL=C su root -c ', $executedCommand);
    }

    public function test_password_echoed_by_remote_terminal_is_masked_in_output(): void
    {
        $ssh = $this->sshPrinting([PrivilegedCommandRunner::SUDO_PROMPT, "s3cret\r\nStatus: active\r\n"]);
        $ssh->shouldReceive('write')->once();

        $result = (new PrivilegedCommandRunner)->run($ssh, 'sudo', 'ufw status', 's3cret');

        $this->assertSame("[hidden]\nStatus: active", $result['output']);
    }

    public function test_quote_escapes_single_quotes_for_posix_shell(): void
    {
        $this->assertSame("'it'\\''s'", PrivilegedCommandRunner::quote("it's"));
    }
}
