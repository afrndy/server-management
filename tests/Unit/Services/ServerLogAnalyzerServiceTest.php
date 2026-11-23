<?php

namespace Tests\Unit\Services;

use App\Services\ServerLogAnalyzerService;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class ServerLogAnalyzerServiceTest extends TestCase
{
    #[TestWith(["tail: cannot open '/var/log/auth.log' for reading: Permission denied\nnot_found"])]
    #[TestWith(["Hint: You are currently not seeing messages from other users and the system.\n-- No entries --"])]
    #[TestWith(['No journal files were opened due to insufficient permissions.'])]
    public function test_reader_permission_errors_mark_log_as_unreadable(string $output): void
    {
        $this->assertTrue((new ServerLogAnalyzerService)->isUnreadableLogOutput($output));
    }

    #[TestWith(['Nov 23 10:00:01 web sshd[123]: Connection closed by 203.0.113.7 port 51234 [preauth]: Permission denied (publickey)'])]
    #[TestWith(['2026/11/23 10:00:00 [crit] 77#77: *1 open() "/var/www/app/index.php" failed (13: Permission denied)'])]
    public function test_permission_denied_inside_log_content_is_still_readable(string $output): void
    {
        $this->assertFalse((new ServerLogAnalyzerService)->isUnreadableLogOutput($output));
    }
}
