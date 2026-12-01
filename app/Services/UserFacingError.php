<?php

namespace App\Services;

use App\Exceptions\CommandTimedOutException;
use App\Exceptions\HostKeyMismatchException;
use App\Exceptions\ScanCancelledException;
use App\Exceptions\SshConnectionException;
use phpseclib4\Exception\BaseException as SshLibraryException;
use Throwable;

/**
 * Turns an exception into text that may be stored on a server, shown to every role and sent in alerts.
 * Only the app's own SSH exceptions (written for operators) and SSH library errors pass through;
 * anything else (database, code errors) is reported to the log and replaced by a generic message,
 * so SQL, file paths or values from a stack trace never reach the UI.
 */
class UserFacingError
{
    public const GENERIC = 'Internal error. Details were written to the application log.';

    public static function message(Throwable $e): string
    {
        if ($e instanceof SshConnectionException
            || $e instanceof HostKeyMismatchException
            || $e instanceof CommandTimedOutException
            || $e instanceof ScanCancelledException
        ) {
            return $e->getMessage();
        }

        if ($e instanceof SshLibraryException) {
            return 'SSH error: '.mb_substr($e->getMessage(), 0, 300);
        }

        report($e);

        return self::GENERIC;
    }
}
