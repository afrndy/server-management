<?php

namespace App\Exceptions;

use Exception;
use Illuminate\Support\Str;

/**
 * A remote command produced no result within the command timeout and was stopped.
 * Its output would be incomplete, so it is never returned as if it were the full answer.
 */
class CommandTimedOutException extends Exception
{
    public function __construct(public readonly int $seconds, public readonly string $command)
    {
        $firstLine = trim((string) strtok($command, "\n"));

        parent::__construct("A command on the server did not finish within {$seconds} seconds and was stopped: ".Str::limit($firstLine, 120));
    }
}
