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
        'RemediationController',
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

    public function testTheScanTriggerStaysAvailableToFree(): void
    {
        // Scanning is the analysis engine behind the Free dashboard, so the scan controller
        // deliberately carries no entitlement gate.
        self::assertStringNotContainsString('entitlement', $this->read('Controller/Backend/ScanController.php'));
    }

    public function testTheCoordinatorAcceptsTheEntitlementService(): void
    {
        $source = $this->read('Remediation/RemediationCoordinator.php');

        self::assertMatchesRegularExpression('/EntitlementPolicy\s+\$entitlement\s*=\s*null/', $source);
        self::assertStringContainsString('EntitlementPolicy::REMEDIATION', $source);
        self::assertStringContainsString('remediationLocked()', $source);
    }

    public function testTheAnalysisEngineIsNeverEntitlementGated(): void
    {
        foreach (['Scan/ScanRunner.php', 'Scan/ScoringService.php', 'Persistence/FindingRepository.php', 'Persistence/SecurityEventRepository.php', 'Persistence/RetentionService.php', 'Command/ScanCommand.php', 'Cron/ScheduledScanCron.php'] as $relative) {
            self::assertStringNotContainsString(
                'EntitlementPolicy',
                $this->read($relative),
                $relative.' is part of the Free analysis engine and must not be gated',
            );
        }
    }

    private function read(string $relative): string
    {
        $path = self::SRC.'/'.$relative;
        self::assertFileExists($path);

        return (string) file_get_contents($path);
    }
}
