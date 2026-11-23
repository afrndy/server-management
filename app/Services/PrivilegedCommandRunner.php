<?php

namespace App\Services;

use phpseclib4\Net\SSH2;

/**
 * Runs a single command as root through sudo or su over an existing SSH session.
 *
 * The password is typed into the prompt over a PTY (never placed on the command
 * line), so it does not show up in `ps`, shell history or sudo's command log.
 */
class PrivilegedCommandRunner
{
    /**
     * Unique sudo prompt so it cannot be confused with command output.
     */
    public const SUDO_PROMPT = '[server-mgmt] sudo password:';

    /**
     * su prompts through PAM; LC_ALL=C keeps it in English ("Password: ").
     */
    protected const SU_PROMPT_REGEX = '/[Pp]assword: ?$/';

    /**
     * Output fragments meaning the elevation itself was refused.
     */
    protected const AUTH_FAILURE_REGEX = '/(su: (Authentication failure|incorrect password|Sorry)|sudo: a password is required|sudo: \d+ incorrect password attempts?|is not in the sudoers file|is not allowed to run sudo|may not run sudo)/i';

    /**
     * @param  'sudo'|'su'  $method
     * @return array{output: string, authenticated: bool}
     */
    public function run(SSH2 $ssh, string $method, string $command, ?string $password): array
    {
        $ssh->enablePTY();

        try {
            $ssh->exec($this->wrap($method, $command, $password !== null));

            $output = $this->readUntilPromptOrExit($ssh, $method);

            if ($this->endsWithPrompt($output, $method)) {
                if ($password === null) {
                    return ['output' => '', 'authenticated' => false];
                }

                $ssh->write($password."\n", SSH2::CHANNEL_EXEC);
                $output = $this->readUntilPromptOrExit($ssh, $method);

                // Prompted again: the password was wrong.
                if ($this->endsWithPrompt($output, $method)) {
                    return ['output' => '', 'authenticated' => false];
                }

                $output = $this->stripPromptRemainder($output);
            }

            $output = $this->clean($output, $password);

            if (preg_match(self::AUTH_FAILURE_REGEX, $output)) {
                return ['output' => $output, 'authenticated' => false];
            }

            return ['output' => $output, 'authenticated' => true];
        } finally {
            $ssh->disablePTY();
        }
    }

    /**
     * Quote a string as one single-quoted POSIX shell word.
     */
    public static function quote(string $text): string
    {
        return "'".str_replace("'", "'\\''", $text)."'";
    }

    /**
     * Build the remote command line. Command output is piped through cat so the
     * command itself does not see a terminal (no pagers, colours or truncation).
     */
    protected function wrap(string $method, string $command, bool $hasPassword): string
    {
        $inner = self::quote($command);

        if ($method === 'su') {
            return "LC_ALL=C su root -c {$inner} 2>&1 | cat";
        }

        $sudoOptions = $hasPassword
            ? '-p '.self::quote(self::SUDO_PROMPT)
            : '-n';

        return "LC_ALL=C sudo {$sudoOptions} -- sh -c {$inner} 2>&1 | cat";
    }

    protected function readUntilPromptOrExit(SSH2 $ssh, string $method): string
    {
        $result = $method === 'su'
            ? $ssh->read(self::SU_PROMPT_REGEX, SSH2::READ_REGEX, SSH2::CHANNEL_EXEC)
            : $ssh->read(self::SUDO_PROMPT, SSH2::READ_SIMPLE, SSH2::CHANNEL_EXEC);

        return is_string($result) ? $result : '';
    }

    protected function endsWithPrompt(string $output, string $method): bool
    {
        $trimmed = rtrim($output, "\r\n");

        return $method === 'su'
            ? (bool) preg_match(self::SU_PROMPT_REGEX, $trimmed)
            : str_ends_with($trimmed, self::SUDO_PROMPT);
    }

    /**
     * Drop what is left of the prompt line after the password was typed.
     *
     * sudo-rs (Ubuntu 26.04) wraps a custom prompt as "[sudo: <prompt>] Password: ", prints an
     * asterisk per typed character and erases them with backspaces. Reading stops right after our
     * prompt text, so "] Password: ****\b \b..." would otherwise lead every command's output.
     * Only a line made of prompt text, asterisks, spaces and backspaces is removed.
     */
    protected function stripPromptRemainder(string $output): string
    {
        return (string) preg_replace('/\A(?:[^\n]*[Pp]assword: ?)?[ *\x08]*\r?\n/', '', $output, 1);
    }

    protected function clean(string $output, ?string $password): string
    {
        $output = str_replace("\r\n", "\n", $output);
        $output = str_replace("\r", '', $output);

        // Defensive: never let a password reach stored scan output, even if a remote tty echoed it.
        if ($password !== null && $password !== '') {
            $output = str_replace($password, '[hidden]', $output);
        }

        return trim($output);
    }
}
