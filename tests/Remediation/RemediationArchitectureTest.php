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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeRemediationHandler;

final class RemediationArchitectureTest extends TestCase
{
    private function finding(string $checkKey): FindingRecord
    {
        return new FindingRecord(
            id: 1,
            checkKey: $checkKey,
            category: 'monitoring',
            severity: Severity::High,
            status: FindingStatus::Open,
            title: 'x',
            summary: 'y',
            evidence: [],
            affectedComponent: null,
            remediationType: RemediationType::Manual,
            scoreWeight: 10,
            firstDetected: new \DateTimeImmutable(),
            lastDetected: new \DateTimeImmutable(),
            resolvedAt: null,
        );
    }

    public function testEveryClassifiedCheckMapsToAValidRemediationClass(): void
    {
        $catalog = new RemediationCatalog();

        foreach ($catalog->all() as $checkKey => $class) {
            self::assertInstanceOf(RemediationClass::class, $class, $checkKey);
            self::assertTrue($catalog->isKnown($checkKey));
        }

        // A handful of specific, load-bearing classifications.
        self::assertSame(RemediationClass::AutoSafe, $catalog->classFor('suite.hardening'));
        self::assertSame(RemediationClass::AutoConfirm, $catalog->classFor('headers.security_headers'));
        self::assertSame(RemediationClass::AutoConfirm, $catalog->classFor('csp.policy_quality'));
        self::assertSame(RemediationClass::AutoConfirm, $catalog->classFor('csp.configuration'));
        self::assertSame(RemediationClass::AutoConfirm, $catalog->classFor('files.sensitive_exposure'));
        self::assertSame(RemediationClass::Assisted, $catalog->classFor('authentication.backend_2fa'));
        self::assertSame(RemediationClass::Manual, $catalog->classFor('files.integrity'));
        self::assertSame(RemediationClass::None, $catalog->classFor('users.inventory'));
    }

    public function testAnUnknownCheckDefaultsToManualNeverAutomatic(): void
    {
        $catalog = new RemediationCatalog();

        self::assertFalse($catalog->isKnown('brand.new.check'));
        self::assertSame(RemediationClass::Manual, $catalog->classFor('brand.new.check'));
    }

    public function testRegistryResolvesTheSupportingHandlerAndFallsBackToTheCatalog(): void
    {
        $handler = new FakeRemediationHandler('h.one', 'a.check', RemediationClass::AutoConfirm);
        $registry = new RemediationRegistry([$handler], new RemediationCatalog());

        self::assertSame($handler, $registry->handlerFor($this->finding('a.check')));
        self::assertSame($handler, $registry->handlerByKey('h.one'));
        self::assertNull($registry->handlerFor($this->finding('b.check')));

        // handler class when one applies, catalog default otherwise
        self::assertSame(RemediationClass::AutoConfirm, $registry->classFor($this->finding('a.check')));
        self::assertSame(RemediationClass::Manual, $registry->classFor($this->finding('files.integrity')));
    }

    public function testTheAssistCatalogNeverDeepLinksIntoDangerousActions(): void
    {
        $catalog = new RemediationCatalog();

        // File integrity / suspicious files stay manual and are never auto-fixable.
        self::assertSame(RemediationClass::Manual, $catalog->classFor('files.suspicious'));
        self::assertSame(RemediationClass::Manual, $catalog->classFor('files.integrity'));
        self::assertSame(RemediationClass::Assisted, $catalog->classFor('extensions.known_vulnerabilities'));
    }
}
