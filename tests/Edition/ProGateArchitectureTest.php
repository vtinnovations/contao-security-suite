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

use PHPUnit\Framework\TestCase;

/**
 * Structural proof that every Pro-only entry point enforces the entitlement server-side, not merely
 * by hiding a button. The analysis engine stays Free: the Dashboard module and the scan trigger are
 * listed here as deliberately ungated, so a regression that gates them fails this test.
 */
final class ProGateArchitectureTest extends TestCase
{
    private const SRC = __DIR__.'/../../src';

    /** Backend modules that must call guardPro() before rendering. */
    private const PRO_MODULES = [
        'IssuesModule', 'EventsModule', 'LoginModule', 'CspModule', 'HeadersModule',
        'UsersModule', 'FilesModule', 'ExtensionsModule', 'SystemModule', 'ReportsModule',
        'SettingsModule', 'SectionModule',
    ];

    /** POST / export controllers that must refuse a Free caller. */
    private const PRO_CONTROLLERS = [
        'CspController', 'HeaderController', 'FileBaselineController', 'SettingsController',
        'ReportExportController', 'EventExportController', 'FindingActionController',
        'RemediationController', 'FileActionController', 'ProtectionController',
    ];

    /** @dataProvider proModules */
    public function testEveryProModuleGuardsBeforeRendering(string $module): void
    {
        $source = $this->read('Backend/'.$module.'.php');

        self::assertMatchesRegularExpression(
            '/if\s*\(\s*!\s*\$this->guardPro\([^)]*\)\s*\)\s*\{\s*return\s*;/',
            $source,
            $module.' must return early when guardPro() denies access',
        );
    }

    /** @return iterable<string, array{string}> */
    public static function proModules(): iterable
    {
        foreach (self::PRO_MODULES as $module) {
            yield $module => [$module];
        }
    }

    /** @dataProvider proControllers */
    public function testEveryProControllerRefusesAFreeCaller(string $controller): void
    {
        $source = $this->read('Controller/Backend/'.$controller.'.php');

        self::assertMatchesRegularExpression(
            '/\$this->entitlement->(isPro\(\)|allows\()/',
            $source,
            $controller.' must consult the central entitlement service',
        );
        self::assertStringContainsString('AccessDeniedException', $source, $controller.' must throw AccessDeniedException');
        self::assertMatchesRegularExpression(
            '/EntitlementPolicy\s+\$entitlement/',
            $source,
            $controller.' must receive EntitlementPolicy by constructor injection',
        );
    }

    /** @return iterable<string, array{string}> */
    public static function proControllers(): iterable
    {
        foreach (self::PRO_CONTROLLERS as $controller) {
            yield $controller => [$controller];
        }
    }

    public function testTheDashboardModuleIsNeverGatedAsPro(): void
    {
        $source = $this->read('Backend/DashboardModule.php');

        self::assertStringNotContainsString('guardPro(', $source);
    }

    public function testTheScanTriggerNeedsALicenceButNotPro(): void
    {
        // Scanning is the Free product — but a signed Free (or Pro) licence is required. The scan
        // controller therefore checks canAnalyse(), never the Pro-only capabilities.
        $source = $this->read('Controller/Backend/ScanController.php');

        self::assertStringContainsString('$this->entitlement->canAnalyse()', $source);
        self::assertStringNotContainsString('isPro()', $source);
        self::assertStringNotContainsString('EntitlementPolicy::REMEDIATION', $source);
    }

    public function testTheCoordinatorAcceptsTheEntitlementService(): void
    {
        $source = $this->read('Remediation/RemediationCoordinator.php');

        self::assertMatchesRegularExpression('/EntitlementPolicy\s+\$entitlement\s*=\s*null/', $source);
        self::assertStringContainsString('EntitlementPolicy::REMEDIATION', $source);
        self::assertStringContainsString('remediationLocked()', $source);
    }

    public function testTheAnalysisEngineIsGatedByAValidFreeOrProLicenceAtItsOwnBoundary(): void
    {
        // The scan service itself refuses an unlicensed installation, so no entry point can bypass it.
        $runner = $this->read('Scan/ScanRunner.php');
        self::assertStringContainsString('EntitlementPolicy::ANALYSE', $runner);
        self::assertStringContainsString('mustAllow(', $runner);

        // The scan controller, the CLI command and the cron all handle the refusal explicitly.
        self::assertStringContainsString('canAnalyse()', $this->read('Controller/Backend/ScanController.php'));
        self::assertStringContainsString('EntitlementDeniedException', $this->read('Command/ScanCommand.php'));
        self::assertStringContainsString('EntitlementDeniedException', $this->read('Cron/ScheduledScanCron.php'));
    }

    public function testDataMaintenanceAndStorageStayUngated(): void
    {
        // Retention / history keeping must keep working whatever the licence state: stored findings,
        // events and history are never deleted or locked because a licence lapsed.
        foreach (['Scan/ScoringService.php', 'Persistence/FindingRepository.php', 'Persistence/SecurityEventRepository.php', 'Persistence/RetentionService.php'] as $relative) {
            self::assertStringNotContainsString('EntitlementPolicy', $this->read($relative), $relative);
        }
    }

    private function read(string $relative): string
    {
        $path = self::SRC.'/'.$relative;
        self::assertFileExists($path);

        return (string) file_get_contents($path);
    }
}
