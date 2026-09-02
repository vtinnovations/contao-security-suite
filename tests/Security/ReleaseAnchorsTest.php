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
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;
use Vtinnovations\ContaoSecuritySuite\DependencyInjection\VtinnovationsContaoSecuritySuiteExtension;
use Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors;

/**
 * The pinned verification material this release ships with. Everything fails closed: an unknown id,
 * an algorithm outside the allowlist, a wrong-length key or an empty set are all refusals, never a
 * reason to accept something unverified.
 */
final class ReleaseAnchorsTest extends TestCase
{
    /** The production key ring, as the bundle extension assembles it. */
    private function pinned(): ReleaseAnchors
    {
        $container = new ContainerBuilder();
        (new VtinnovationsContaoSecuritySuiteExtension())->load([], $container);
        $anchors = $container->getParameter('contao_security_suite.release_anchors');

        self::assertIsArray($anchors);

        return new ReleaseAnchors($anchors);
    }

    public function testTheProductionRingIsNotEmptyAndCarriesTheActiveKey(): void
    {
        $anchors = $this->pinned();

        self::assertFalse($anchors->isEmpty(), 'A distributable build must pin verification material.');
        self::assertContains('vtone-2026a', $anchors->ids());
        self::assertNotNull($anchors->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_RECORD));
        self::assertNotNull($anchors->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_ENVELOPE));
        self::assertNotNull($anchors->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_REQUEST));
    }

    public function testTheActiveKeyReassemblesToItsApprovedFingerprint(): void
    {
        $key = $this->pinned()->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_RECORD);

        self::assertNotNull($key);
        self::assertSame(SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES, \strlen($key));
        self::assertSame('edcd614e70c59ce092ee08b2541b2aa226598dcf721e3ef36e8bfd7a6ea38316', hash('sha256', $key));
    }

    public function testTheFingerprintPrefixAliasResolvesToTheSameKey(): void
    {
        $anchors = $this->pinned();

        self::assertSame(
            $anchors->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_RECORD),
            $anchors->find('edcd614e70c59ce0', 'ed25519', ReleaseAnchors::PURPOSE_RECORD),
        );
    }

    public function testAnAlgorithmMismatchIsRefused(): void
    {
        self::assertNull($this->pinned()->find('vtone-2026a', 'rsa-sha256', ReleaseAnchors::PURPOSE_RECORD));
        self::assertNull($this->pinned()->find('vtone-2026a', '', ReleaseAnchors::PURPOSE_RECORD));
    }

    public function testAnUnknownKeyIdIsRefused(): void
    {
        self::assertNull($this->pinned()->find('vtone-2099z', 'ed25519', ReleaseAnchors::PURPOSE_RECORD));
    }

    public function testAnEmptyRingVerifiesNothing(): void
    {
        $anchors = new ReleaseAnchors([]);

        self::assertTrue($anchors->isEmpty());
        self::assertSame([], $anchors->ids());
        self::assertSame([], $anchors->usableFor(ReleaseAnchors::PURPOSE_RECORD));
        self::assertNull($anchors->find('vtone-2026a', 'ed25519', ReleaseAnchors::PURPOSE_RECORD));
    }

    /**
     * @dataProvider unusableMaterial
     */
    public function testMalformedMaterialIsNeverCounted(array $anchor): void
    {
        self::assertTrue((new ReleaseAnchors([$anchor]))->isEmpty());
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function unusableMaterial(): iterable
    {
        $ok = ['id' => 'x', 'algorithm' => 'ed25519', 'purposes' => [ReleaseAnchors::PURPOSE_RECORD]];

        yield 'empty key' => [$ok + ['key' => '']];
        yield 'placeholder text' => [$ok + ['key' => '<the public key>']];
        yield 'not base64' => [$ok + ['key' => '!!!not-base64!!!']];
        yield 'wrong length' => [$ok + ['key' => base64_encode(str_repeat("\1", 16))]];
        yield 'all zero' => [$ok + ['key' => base64_encode(str_repeat("\0", 32))]];
        yield 'wrong algorithm' => [['id' => 'x', 'algorithm' => 'rsa', 'purposes' => [ReleaseAnchors::PURPOSE_RECORD], 'key' => base64_encode(str_repeat("\1", 32))]];
        yield 'no purposes' => [['id' => 'x', 'algorithm' => 'ed25519', 'purposes' => [], 'key' => base64_encode(str_repeat("\1", 32))]];
        yield 'fingerprint mismatch' => [$ok + ['key' => base64_encode(str_repeat("\1", 32)), 'fingerprint' => str_repeat('0', 64)]];
    }

    public function testTheBundleExtensionSourceCarriesNoPrivateMaterial(): void
    {
        $source = (string) file_get_contents(__DIR__.'/../../src/DependencyInjection/VtinnovationsContaoSecuritySuiteExtension.php');

        foreach (['PRIVATE KEY', 'sodium_crypto_sign_secretkey', 'BEGIN OPENSSH', 'BEGIN RSA'] as $forbidden) {
            self::assertStringNotContainsString($forbidden, $source);
        }
    }
}
