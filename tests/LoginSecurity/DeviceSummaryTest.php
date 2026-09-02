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

namespace Vtinnovations\ContaoSecuritySuite\Tests\LoginSecurity;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\DeviceSummary;

final class DeviceSummaryTest extends TestCase
{
    /**
     * @dataProvider agents
     */
    public function testSummarisesConservatively(?string $ua, ?string $expected): void
    {
        self::assertSame($expected, DeviceSummary::of($ua));
    }

    public static function agents(): array
    {
        return [
            'null' => [null, null],
            'blank' => ['   ', null],
            'chrome on mac' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36', 'Chrome on macOS'],
            'firefox on windows' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0', 'Firefox on Windows 10/11'],
            'curl' => ['curl/8.4.0', 'curl'],
            'unknown token' => ['SomeInternalTool/1.0', null],
        ];
    }
}
