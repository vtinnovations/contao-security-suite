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
use Vtinnovations\ContaoSecuritySuite\Check\Checks\CspInlineStyleCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspCapabilities;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class CspInlineStyleCheckTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private CspConfigRepository $configs;
    private CspApplicator $applicator;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-30 10:00:00'));
        $capabilities = new CspCapabilities();
        $this->configs = new CspConfigRepository($this->connection, $this->clock);

        $this->applicator = new CspApplicator(
            $this->connection,
            new SiteRootProvider($this->connection),
            new CspPolicyBuilder(
                new CspPresetRegistry($capabilities),
                new CspRuleParser($capabilities),
                new CspPolicyValidator(new CspParser(new PolicyManager()), $capabilities),
            ),
            $this->configs,
            new CspBackupRepository($this->connection, $this->clock),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
        );
    }

    private function check(): CspInlineStyleCheck
    {
        return new CspInlineStyleCheck(new SiteRootProvider($this->connection), $this->configs);
    }

    public function testPassesWhenEveryManagedPolicyRestrictsInlineStyles(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'strict.example', csp: false);
        $this->configs->saveDraft($id, new CspBuildRequest(selectedPresets: [['id' => 'google-fonts', 'options' => []]]), 'admin');
        $this->applicator->apply($id, 'admin');

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Passed, $result->outcome);
    }

    public function testGivesALowAdvisoryWhenTheCompatFallbackIsEnabled(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'compat.example', csp: false);
        $this->configs->saveDraft($id, new CspBuildRequest(selectedPresets: [
            ['id' => 'google-fonts', 'options' => []],
            ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
        ]), 'admin');
        $this->applicator->apply($id, 'admin');

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertSame(Severity::Low, $result->severity);
        self::assertSame(2, $result->weight, 'small, proportional score impact');
        self::assertStringContainsString('compatibility', $result->title);
    }

    public function testGivesAMediumAdvisoryForTheLegacyStyleSrcOptIn(): void
    {
        $id = SqliteDatabase::addRoot($this->connection, 'legacy.example', csp: false);
        $this->configs->saveDraft($id, new CspBuildRequest(customRules: "style-src 'unsafe-inline'", allowUnsafeInlineStyle: true), 'admin');
        $this->applicator->apply($id, 'admin');

        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertSame(Severity::Medium, $result->severity);
        self::assertGreaterThan(2, $result->weight, 'larger impact than the granular/compat case');
    }

    public function testRootsAreGradedIndependently(): void
    {
        $a = SqliteDatabase::addRoot($this->connection, 'a.example', csp: false);
        $b = SqliteDatabase::addRoot($this->connection, 'b.example', csp: false);

        $this->configs->saveDraft($a, new CspBuildRequest(selectedPresets: [['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []]]), 'admin');
        $this->applicator->apply($a, 'admin');

        $this->configs->saveDraft($b, new CspBuildRequest(selectedPresets: [['id' => 'youtube', 'options' => []]]), 'admin');
        $this->applicator->apply($b, 'admin');

        // Root B's stored policy must not contain the inline-style relaxation.
        $policyB = (string) $this->connection->fetchOne('SELECT csp FROM tl_page WHERE id = :id', ['id' => $b]);
        self::assertStringNotContainsString("'unsafe-inline'", $policyB);

        // The check sees one compat root and grades at Low.
        $result = $this->check()->run();
        self::assertSame(Severity::Low, $result->severity);
    }
}
