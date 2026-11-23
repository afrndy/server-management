<?php

namespace App\Exceptions;

use Exception;

/**
 * A user cancelled the scan; thrown at the next stage boundary, before anything is saved.
 */
class ScanCancelledException extends Exception
{
    public function __construct(public readonly string $stage)
    {
        parent::__construct("Scan cancelled before stage \"{$stage}\".");
    }
}
