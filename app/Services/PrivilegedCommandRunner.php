<?php

namespace App\Services;

use phpseclib4\Net\SSH2;

/**
 * Runs a single command as root through sudo or su over an existing SSH session.
 *
 * The password is typed into the prompt over a PTY (never placed on the command
 * line), so it does not show up in `ps`, shell history or sudo's command log.
 *
 * Command output can contain text other people control (log lines, user names), so the
 * prompt is never searched for in it: the elevated command first prints a random marker,
 * only text before that marker can be a prompt, and everything after it is read to the end
 * of the channel. The sudo prompt is random per call as well.
 *
 * su/sudo are started through /usr/bin/env with a clean environment, so shell functions or
 * aliases of the login account cannot stand in for them. This does not help against a login
 * account that controls the whole session (a forced command= in authorized_keys or a hostile
 * shell rc file): with the su and sudo-password methods that account can still capture the
 * password. Direct root key login or NOPASSWD sudo avoids typing a password at all.
 */
class PrivilegedCommandRunner
{
    public const SUDO_PROMPT_PREFIX = '[server-mgmt ';

    public const MARKER_PREFIX = '@@server-mgmt-start-';

    /**
     * su prompts through PAM; LC_ALL=C keeps it in English ("Password: ").
     */
    protected const SU_PROMPT_REGEX = '[Pp]assword: ?$';

    protected const CLEAN_ENVIRONMENT = '/usr/bin/env -i LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

    /**
     * @param  'sudo'|'su'  $method
     * @return array{output: string, authenticated: bool}
     */
    public function run(SSH2 $ssh, string $method, string $command, ?string $password): array
    {
        $marker = self::MARKER_PREFIX.$this->nonce();
        $sudoPrompt = self::SUDO_PROMPT_PREFIX.$this->nonce().'] sudo password:';

        $ssh->enablePTY();

        try {
            $ssh->exec($this->wrap($method, $command, $password !== null, $sudoPrompt, $marker));

            $head = $this->readUntilPromptOrMarker($ssh, $method, $sudoPrompt, $marker);

            if (! str_contains($head, $marker)) {
                if ($password === null || ! $this->endsWithPrompt($head, $method, $sudoPrompt)) {
                    return ['output' => '', 'authenticated' => false];
                }

                $ssh->write($password."\n", SSH2::CHANNEL_EXEC);
                $head = $this->readUntilPromptOrMarker($ssh, $method, $sudoPrompt, $marker);

                // Prompted again, or refused before the command started: the password was not accepted.
                if (! str_contains($head, $marker)) {
                    return ['output' => '', 'authenticated' => false];
                }
            }

            $body = substr($head, strpos($head, $marker) + strlen($marker));
            $rest = $ssh->read('', SSH2::READ_SIMPLE, SSH2::CHANNEL_EXEC);

            return ['output' => $this->clean($body.(is_string($rest) ? $rest : ''), $password), 'authenticated' => true];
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

    protected function nonce(): string
    {
        return bin2hex(random_bytes(8));
    }

    /**
     * Build the remote command line. Command output is piped through cat so the
     * command itself does not see a terminal (no pagers, colours or truncation).
     */
    protected function wrap(string $method, string $command, bool $hasPassword, string $sudoPrompt, string $marker): string
    {
        $inner = self::quote("echo {$marker}; {$command}");

        if ($method === 'su') {
            return self::CLEAN_ENVIRONMENT." su root -c {$inner} 2>&1 | cat";
        }

        $sudoOptions = $hasPassword
            ? '-p '.self::quote($sudoPrompt)
            : '-n';

        return self::CLEAN_ENVIRONMENT." sudo {$sudoOptions} -- sh -c {$inner} 2>&1 | cat";
    }

    /**
     * Reads until the start marker or a prompt (whichever comes first), or the end of the channel.
     */
    protected function readUntilPromptOrMarker(SSH2 $ssh, string $method, string $sudoPrompt, string $marker): string
    {
        $prompt = $method === 'su' ? self::SU_PROMPT_REGEX : preg_quote($sudoPrompt, '/');
        $result = $ssh->read('/'.preg_quote($marker, '/').'|'.$prompt.'/', SSH2::READ_REGEX, SSH2::CHANNEL_EXEC);

        return is_string($result) ? $result : '';
    }

    protected function endsWithPrompt(string $output, string $method, string $sudoPrompt): bool
    {
        $trimmed = rtrim($output, "\r\n");

        return $method === 'su'
            ? (bool) preg_match('/'.self::SU_PROMPT_REGEX.'/', $trimmed)
            : str_ends_with($trimmed, $sudoPrompt);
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
