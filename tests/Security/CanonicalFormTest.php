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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Security;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Security\CanonicalForm;

/**
 * `vt-one/canonical-json-v1`: the exact bytes both sides sign. If this drifts, every record fails
 * verification, so the rules are pinned by fixed vectors.
 */
final class CanonicalFormTest extends TestCase
{
    private CanonicalForm $canonical;

    protected function setUp(): void
    {
        $this->canonical = new CanonicalForm();
    }

    public function testTheSignatureFieldIsNeverPartOfTheSignedBytes(): void
    {
        $a = $this->canonical->signedBytes(['b' => 2, 'a' => 1, 'signature' => 'first']);
        $b = $this->canonical->signedBytes(['b' => 2, 'a' => 1, 'signature' => 'second']);

        self::assertSame('{"a":1,"b":2}', $a);
        self::assertSame($a, $b);
    }

    public function testObjectKeysAreSortedBytewiseAtEveryDepth(): void
    {
        self::assertSame(
            '{"outer":{"a":1,"b":{"x":1,"y":2}},"z":[{"a":1,"b":2}]}',
            $this->canonical->encode(['z' => [['b' => 2, 'a' => 1]], 'outer' => ['b' => ['y' => 2, 'x' => 1], 'a' => 1]]),
        );
    }

    public function testListOrderIsPreserved(): void
    {
        self::assertSame(
            '{"license_domains":["staging.example.com","example.com"]}',
            $this->canonical->encode(['license_domains' => ['staging.example.com', 'example.com']]),
        );
    }

    public function testScalarTypesArePreserved(): void
    {
        self::assertSame(
            '{"a":true,"b":false,"c":null,"d":-5,"e":"","f":"0"}',
            $this->canonical->encode(['f' => '0', 'e' => '', 'd' => -5, 'c' => null, 'b' => false, 'a' => true]),
        );
    }

    public function testSlashesAndUnicodeAreNotEscaped(): void
    {
        self::assertSame(
            '{"path":"/rest/api/v1/verify","text":"Sicherheitsprüfung"}',
            $this->canonical->encode(['text' => 'Sicherheitsprüfung', 'path' => '/rest/api/v1/verify']),
        );
    }

    public function testAFixedRecordVector(): void
    {
        $fields = [
            'schema_version' => 2,
            'project_slug' => 'contao-security-suite',
            'license_package' => 'pro',
            'license_domains' => ['example.com', 'staging.example.com'],
            'license_lifetime' => true,
            'license_expires_at' => null,
            'signature' => 'ignored',
        ];

        self::assertSame(
            '{"license_domains":["example.com","staging.example.com"],"license_expires_at":null,'
                .'"license_lifetime":true,"license_package":"pro","project_slug":"contao-security-suite","schema_version":2}',
            $this->canonical->signedBytes($fields),
        );
    }
}
