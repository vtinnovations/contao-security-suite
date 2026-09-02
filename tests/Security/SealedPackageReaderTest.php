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
use Vtinnovations\ContaoSecuritySuite\Security\SealedPackageReader;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;

/**
 * The seal proves the delivery: these exact bytes, at this version, are what the vendor published.
 * Order is deliberate — strict Base64, seal signature, then the MD5 tripwire over the exact bytes.
 */
final class SealedPackageReaderTest extends TestCase
{
    private SignedRecordFactory $factory;
    private SealedPackageReader $reader;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->reader = new SealedPackageReader(new CanonicalForm(), $this->factory->anchors());
    }

    public function testAWellFormedPackageOpensToItsExactBytes(): void
    {
        $wire = $this->factory->wire();

        self::assertSame($wire['bytes'], $this->reader->open($wire['payload_b64'], $wire['integrity']));
    }

    public function testAWhitespaceMutationInThePayloadIsRejected(): void
    {
        $wire = $this->factory->wire();
        $mutated = base64_encode($wire['bytes'].' ');

        self::assertNull($this->reader->open($mutated, $wire['integrity']));
    }

    public function testEditingTheRecordAndRecalculatingTheMd5IsRejected(): void
    {
        $wire = $this->factory->wire();
        $edited = str_replace('"license_version":7', '"license_version":99', $wire['bytes']);
        $seal = $wire['integrity'];
        $seal['license_md5'] = md5($edited); // the attacker recomputes the digest

        self::assertNull($this->reader->open(base64_encode($edited), $seal), 'The seal signature must stop this.');
    }

    public function testASealForAnotherProductIsRejected(): void
    {
        $wire = $this->factory->wire();
        $seal = $this->factory->seal($wire['bytes'], ['project_slug' => 'some-other-product']);

        self::assertNull($this->reader->open($wire['payload_b64'], $seal));
    }

    public function testAnUnsignedSealIsRejected(): void
    {
        $wire = $this->factory->wire();
        $seal = $wire['integrity'];
        $seal['signature'] = base64_encode(str_repeat("\0", SODIUM_CRYPTO_SIGN_BYTES));

        self::assertNull($this->reader->open($wire['payload_b64'], $seal));
    }

    public function testAnEmptyAnchorRingOpensNothing(): void
    {
        $reader = new SealedPackageReader(new CanonicalForm(), new \Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors([]));
        $wire = $this->factory->wire();

        self::assertNull($reader->open($wire['payload_b64'], $wire['integrity']));
    }
}
