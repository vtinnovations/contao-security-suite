<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Tests\Site;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Site\OpenSslTlsProbe;
use Vtinnovations\ContaoSecuritySuite\Site\PublicHostPolicy;

final class PublicHostPolicyTest extends TestCase
{
    public function testOnlyAPlainPublicHostnameIsAccepted(): void
    {
        $policy = new PublicHostPolicy();

        self::assertSame('example.com', $policy->normalize('Example.com.'));
        self::assertNull($policy->normalize('https://example.com/'));
        self::assertNull($policy->normalize('example.com:8443'));
        self::assertNull($policy->normalize('example.com@127.0.0.1'));
        self::assertNull($policy->normalize('127.0.0.1'));
        self::assertTrue($policy->isLocal('offline.example'));
    }

    public function testTlsProbeRefusesUnsafeConfiguredHostWithoutOpeningAStream(): void
    {
        $result = (new OpenSslTlsProbe(new PublicHostPolicy()))->probe('example.com@127.0.0.1');

        self::assertFalse($result->available);
        self::assertStringContainsString('public DNS hostname', (string) $result->error);
    }
}
