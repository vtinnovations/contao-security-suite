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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Headers;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConflictAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Headers\ObservedHeaders;

final class HeaderConfigurationTest extends TestCase
{
    public function testCompileProducesOnlyManagedHeaders(): void
    {
        $policy = new AppHeaderPolicy(
            contentTypeOptions: true,
            referrerPolicy: 'strict-origin-when-cross-origin',
            frameOptions: 'sameorigin',
            permissionsPolicy: ['camera' => '()', 'geolocation' => '(self)'],
        );

        $headers = $policy->compile();

        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('strict-origin-when-cross-origin', $headers['Referrer-Policy']);
        self::assertSame('SAMEORIGIN', $headers['X-Frame-Options']);
        self::assertSame('camera=(), geolocation=(self)', $headers['Permissions-Policy']);
        self::assertArrayNotHasKey('Strict-Transport-Security', $headers);
        self::assertArrayNotHasKey('Cross-Origin-Embedder-Policy', $headers);
    }

    public function testNullFieldsAreNotManaged(): void
    {
        self::assertSame([], AppHeaderPolicy::empty()->compile());
    }

    public function testRecommendedPresetIsSafeAndStrictAddsIsolation(): void
    {
        $registry = new HeaderPresetRegistry();

        $recommended = $registry->apply(HeaderPresetRegistry::RECOMMENDED, AppHeaderPolicy::empty())->compile();
        self::assertSame('nosniff', $recommended['X-Content-Type-Options']);
        self::assertArrayNotHasKey('Cross-Origin-Embedder-Policy', $recommended, 'Recommended never enables COEP');
        self::assertArrayNotHasKey('Cross-Origin-Opener-Policy', $recommended);

        $strict = $registry->apply(HeaderPresetRegistry::STRICT, AppHeaderPolicy::empty())->compile();
        self::assertSame('same-origin', $strict['Cross-Origin-Opener-Policy']);
        self::assertSame('DENY', $strict['X-Frame-Options']);
        self::assertArrayNotHasKey('Cross-Origin-Embedder-Policy', $strict, 'even Strict does not blindly enable COEP');

        self::assertNotEmpty($registry->changes(HeaderPresetRegistry::RECOMMENDED));
        self::assertNotEmpty($registry->changes(HeaderPresetRegistry::STRICT));
    }

    public function testAnalyzerDetectsDuplicateAndInsecureCombinations(): void
    {
        $observed = new ObservedHeaders(
            available: true,
            url: 'https://example.com/',
            statusCode: 200,
            headers: [
                'content-security-policy' => ["default-src 'self'", "default-src 'none'"],
                'access-control-allow-origin' => ['*'],
                'access-control-allow-credentials' => ['true'],
                'x-xss-protection' => ['1; mode=block'],
            ],
        );

        $conflicts = (new HeaderConflictAnalyzer())->analyze(['X-Content-Type-Options' => 'nosniff'], $observed);
        $codes = array_map(static fn ($c): string => $c->code, $conflicts);

        self::assertContains('duplicate', $codes);
        self::assertContains('cors_wildcard_credentials', $codes);
        self::assertContains('legacy_xss_protection', $codes);

        $cors = array_values(array_filter($conflicts, static fn ($c): bool => 'cors_wildcard_credentials' === $c->code))[0];
        self::assertSame(Severity::High, $cors->severity);
    }

    public function testAnalyzerReturnsNothingWhenResponseNotObserved(): void
    {
        $conflicts = (new HeaderConflictAnalyzer())->analyze(['X-Frame-Options' => 'DENY'], ObservedHeaders::unavailable('https://x/', 'offline'));

        self::assertSame([], $conflicts);
    }
}
