<?php

namespace App\Exceptions;

use Exception;

/**
 * An SSH problem the user can act on (wrong credentials, unreachable host key, no session).
 * Its message is written for operators and may be shown in the UI.
 */
class SshConnectionException extends Exception {}
