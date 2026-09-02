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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Csp;

use Contao\CoreBundle\Csp\CspParser;
use Doctrine\DBAL\Connection;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\CspPolicyQualityCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspCapabilities;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class CspPolicyQualityCheckTest extends TestCase
{
    private Connection $connection;
    private CspConfigRepository $configs;
    private CspApplicator $applicator;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $clock = new FrozenClock(new \DateTimeImmutable('2026-08-30 10:00:00'));
        $capabilities = new CspCapabilities();
        $this->configs = new CspConfigRepository($this->connection, $clock);

        $this->applicator = new CspApplicator(
            $this->connection,
            new SiteRootProvider($this->connection),
            new CspPolicyBuilder(
                new CspPresetRegistry($capabilities),
                new CspRuleParser($capabilities),
                new CspPolicyValidator(new CspParser(new PolicyManager()), $capabilities),
            ),
            $this->configs,
            new CspBackupRepository($this->connection, $clock),
            new SecurityEventRepository($this->connection, $clock),
            $clock,
        );
    }

    private function check(): CspPolicyQualityCheck
    {
        return new CspPolicyQualityCheck(
            new SiteRootProvider($this->connection),
            new CspPolicyValidator(new CspParser(new PolicyManager())),
            $this->configs,
        );
    }

    public function testInlineStyleAttributeCompatDoesNotEscalatePolicyQuality(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'compat.example', csp: false);
        $this->configs->saveDraft($id, new CspBuildRequest(selectedPresets: [
            ['id' => 'google-fonts', 'options' => []],
            ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
        ]), 'admin');
        $this->applicator->apply($id, 'admin');

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Passed, $result->outcome, 'the deliberate compat fallback is not a policy weakness');
    }

    public function testGenuineWeaknessesStillTriggerAWarning(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'weak.example', csp: true, cspPolicy: "default-src 'self'; script-src 'self' 'unsafe-eval'; img-src *");

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
    }

    public function testReportingEnabledOnAManagedRootIsFlagged(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'reporting.example', csp: true, reportOnly: true, cspPolicy: "default-src 'self'");
        $this->configs->markApplied($id, "default-src 'self'", 'admin');

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
    }
}
