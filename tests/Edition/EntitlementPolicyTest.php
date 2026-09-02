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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Edition;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The central entitlement service: the one place that decides Free vs Pro.
 *
 * Only a valid signed `pro` or (unexpired) `trial` record bound to this exact host resolves to Pro.
 * Everything else — no licence, an invalid one, a domain mismatch, an expired term, a signed Free
 * record, a broken resolver — resolves to Free, and the Free edition never carries a Pro capability.
 * The Security Dashboard is never gated in any case.
 */
final class EntitlementPolicyTest extends TestCase
{
    private SignedRecordFactory $factory;
    private Connection $connection;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
    }

    private function policy(?string $recordBytes, ?string $servedHost = SignedRecordFactory::HOST): EntitlementPolicy
    {
        return new EntitlementPolicy($this->factory->resolver($this->connection, $recordBytes, $servedHost));
    }

    public function testNoLicenceResolvesToFree(): void
    {
        $policy = $this->policy(null);

        self::assertTrue($policy->isFree());
        self::assertFalse($policy->isPro());
        self::assertTrue($policy->allowsDashboard());
        self::assertFalse($policy->allows(EntitlementPolicy::SECURITY_MODULES));
        self::assertFalse($policy->allows(EntitlementPolicy::REMEDIATION));
        self::assertFalse($policy->allows(EntitlementPolicy::REPORTS));
        self::assertFalse($policy->allows(EntitlementPolicy::SETTINGS));
        self::assertSame('unlicensed', $policy->statusKey());
    }

    public function testAValidProRecordResolvesToPro(): void
    {
        $policy = $this->policy($this->factory->recordBytes());

        self::assertTrue($policy->isPro());
        self::assertSame('pro_active', $policy->statusKey());

        foreach ([EntitlementPolicy::SECURITY_MODULES, EntitlementPolicy::REMEDIATION, EntitlementPolicy::REPORTS, EntitlementPolicy::SETTINGS] as $cap) {
            self::assertTrue($policy->allows($cap), $cap.' must be granted to Pro');
        }
    }

    public function testAValidTrialResolvesToPro(): void
    {
        $policy = $this->policy($this->factory->recordBytes([], 'trial'));

        self::assertTrue($policy->isPro());
        self::assertSame('trial_active', $policy->statusKey());
        self::assertTrue($policy->allows(EntitlementPolicy::REMEDIATION));
    }

    public function testASignedFreeRecordResolvesToFree(): void
    {
        $policy = $this->policy($this->factory->recordBytes([], 'free'));

        self::assertTrue($policy->isFree());
        self::assertSame('free_active', $policy->statusKey());
        self::assertFalse($policy->allows(EntitlementPolicy::SECURITY_MODULES));
    }

    public function testAnExpiredTrialFallsBackToFree(): void
    {
        $policy = $this->policy($this->factory->recordBytes(
            ['license_lifetime' => false, 'license_expires_at' => time() - 10],
            'trial',
        ));

        self::assertTrue($policy->isFree());
        self::assertSame('expired', $policy->statusKey());
    }

    public function testAnExpiredProWithASignedFreeFallbackIsFree(): void
    {
        $policy = $this->policy($this->factory->recordBytes(
            ['license_lifetime' => false, 'license_expires_at' => time() - 10, 'free_available' => true],
            'pro',
        ));

        self::assertTrue($policy->isFree());
        self::assertSame('pro_expired_free', $policy->statusKey());
        self::assertFalse($policy->allows(EntitlementPolicy::REMEDIATION));
    }

    public function testARecordBoundToAnotherDomainIsFree(): void
    {
        $policy = $this->policy($this->factory->recordBytes([
            'license_domain' => 'not-this-instance.example',
            'license_domains' => ['not-this-instance.example'],
        ]));

        self::assertTrue($policy->isFree());
        self::assertSame('domain_mismatch', $policy->statusKey());
    }

    public function testARevokedRecordIsFree(): void
    {
        $policy = $this->policy($this->factory->recordBytes(['validation_status' => 'revoked']));

        self::assertTrue($policy->isFree());
        self::assertSame('invalid', $policy->statusKey());
    }

    public function testATamperedSignatureIsFree(): void
    {
        $bytes = $this->factory->recordBytes();
        $tampered = str_replace('"license_version":7', '"license_version":9', $bytes);

        $policy = $this->policy($tampered);

        self::assertTrue($policy->isFree());
        self::assertSame('invalid', $policy->statusKey());
    }

    public function testAuthenticStateWithoutTheSignedHostSetRequiresARefresh(): void
    {
        $policy = $this->policy($this->factory->legacyRecordBytes());

        self::assertTrue($policy->isFree());
        self::assertSame('refresh_required', $policy->statusKey());
    }

    public function testEvaluationIsFailSafeWithNoResolver(): void
    {
        $policy = EntitlementPolicy::free();

        self::assertTrue($policy->isFree());
        self::assertTrue($policy->allowsDashboard());
        self::assertFalse($policy->allows(EntitlementPolicy::REMEDIATION));
    }

    public function testMustAllowThrowsForFree(): void
    {
        $this->expectException(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException::class);

        $this->policy(null)->mustAllow(EntitlementPolicy::REMEDIATION);
    }
}
