<?php

namespace App\Exceptions;

use Exception;

/**
 * The server presented a different SSH host key than the one trusted earlier.
 * No credentials are sent when this is thrown.
 */
class HostKeyMismatchException extends Exception
{
    public function __construct(
        public readonly string $host,
        public readonly string $expectedFingerprint,
        public readonly string $actualFingerprint,
    ) {
        parent::__construct(
            "SSH host key for {$host} has CHANGED (expected {$expectedFingerprint}, got {$actualFingerprint}). "
            .'This can mean a man-in-the-middle attack, so no credentials were sent. '
            .'If the server was reinstalled or its keys were rotated, an admin can reset the trusted host key on the server page.'
        );
    }
}
