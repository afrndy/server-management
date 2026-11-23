<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\Parsers\ApacheConfigParser;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class ApacheConfigParserTest extends TestCase
{
    /**
     * Debian layout: defaults in apache2.conf, hardening in conf-enabled, sites last.
     */
    protected const DUMP = <<<'APACHE'
# configuration file /etc/apache2/apache2.conf:
Timeout 300
KeepAlive On
<Directory /var/www/>
	Options Indexes FollowSymLinks
	AllowOverride None
</Directory>
IncludeOptional conf-enabled/*.conf
IncludeOptional sites-enabled/*.conf
# configuration file /etc/apache2/conf-enabled/security.conf:
ServerTokens OS
ServerSignature On
TraceEnable Off
# configuration file /etc/apache2/conf-enabled/zz-hardening.conf:
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
</IfModule>
ServerTokens Prod
# configuration file /etc/apache2/sites-enabled/shop.conf:
<VirtualHost *:80>
    ServerName shop.example.com
    Redirect permanent / https://shop.example.com/
</VirtualHost>
<VirtualHost *:443>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
    SSLEngine on
    SSLProtocol all -SSLv3
    SSLCertificateFile /etc/letsencrypt/live/shop.example.com/fullchain.pem
    Header always set X-Frame-Options SAMEORIGIN
    <Directory /var/www/shop>
        Options -Indexes
    </Directory>
</VirtualHost>
APACHE;

    public function test_later_directives_win_across_included_files(): void
    {
        $parsed = (new ApacheConfigParser)->parse(self::DUMP);

        $this->assertTrue($parsed['full_config_read']);
        $this->assertSame('prod', $parsed['server_tokens']);
        $this->assertSame('on', $parsed['server_signature']);
        $this->assertSame('off', $parsed['trace_enable']);
        $this->assertSame(300, $parsed['timeout']);
        $this->assertTrue($parsed['keep_alive']);
    }

    public function test_directory_listing_is_reported_with_its_section_but_minus_indexes_is_not(): void
    {
        $parsed = (new ApacheConfigParser)->parse(self::DUMP);

        $this->assertSame(['/etc/apache2/apache2.conf (<directory /var/www/>)'], $parsed['directory_listing']);
    }

    public function test_describes_virtual_hosts(): void
    {
        $vhosts = (new ApacheConfigParser)->parse(self::DUMP)['vhosts'];

        $this->assertCount(2, $vhosts);
        [$plain, $tls] = $vhosts;

        $this->assertSame([80], $plain['ports']);
        $this->assertFalse($plain['ssl']);
        $this->assertTrue($plain['redirects_to_https']);

        $this->assertSame([443], $tls['ports']);
        $this->assertTrue($tls['ssl']);
        $this->assertSame(['shop.example.com', 'www.shop.example.com'], $tls['names']);
        $this->assertSame(['TLSv1', 'TLSv1.1'], $tls['weak_tls_protocols']);
        $this->assertSame(['/etc/letsencrypt/live/shop.example.com/fullchain.pem'], $tls['certificates']);
    }

    public function test_global_headers_inside_ifmodule_merge_with_vhost_headers(): void
    {
        $tls = (new ApacheConfigParser)->parse(self::DUMP)['vhosts'][1];

        $this->assertEqualsCanonicalizing(['x-content-type-options', 'x-frame-options'], $tls['headers']);
    }

    /**
     * @param  array<int, string>|null  $expected
     */
    #[TestWith(['all -SSLv3', ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']])]
    #[TestWith(['all -SSLv3 -TLSv1 -TLSv1.1', ['TLSv1.2', 'TLSv1.3']])]
    #[TestWith(['-all +TLSv1.2 +TLSv1.3', ['TLSv1.2', 'TLSv1.3']])]
    #[TestWith(['TLSv1.2', ['TLSv1.2']])]
    #[TestWith(['', null])]
    public function test_evaluates_ssl_protocol_expressions(string $value, ?array $expected): void
    {
        $this->assertSame($expected, ApacheConfigParser::enabledProtocols($value));
    }

    public function test_output_without_dump_markers_is_unreadable(): void
    {
        $this->assertNull((new ApacheConfigParser)->parse("cat: /etc/apache2/sites-enabled/shop.conf: Permission denied\n"));
    }
}
