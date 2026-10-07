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
 * Every executable surface of the product is classified for licensing, so that a controller, command,
 * cron job or listener added later cannot ship without a deliberate entitlement decision.
 */
final class LicenceSurfaceCoverageTest extends TestCase
{
    private const SRC = __DIR__.'/../../src';

    /** Controllers: what the licence must allow. */
    private const CONTROLLERS = [
        'ScanController' => 'analyse',           // valid Free OR Pro
        'CspController' => 'pro',
        'EventExportController' => 'pro',
        'FileActionController' => 'pro',
        'FileBaselineController' => 'pro',
        'FindingActionController' => 'pro',
        'HeaderController' => 'pro',
        'IncidentEvidenceController' => 'pro',
        'ProtectionController' => 'pro',
        'RemediationController' => 'pro',
        'ReportExportController' => 'pro',
        'SettingsController' => 'pro',
    ];

    /** Cron jobs: how they meet the licence. */
    private const CRONS = [
        'ScheduledScanCron' => 'analyse',        // the scan service refuses without a licence
        'ExternalEnforcementCron' => 'pro',      // ExternalEnforcementService::processPending is Pro-gated
        'ThreatIntelligenceCron' => 'pro',       // ThreatIntelligenceService::processPending is Pro-gated
        'RetentionCron' => 'housekeeping',       // database hygiene, never gated
        'EditionRefreshCron' => 'licence',       // the licence maintains itself
    ];

    private const COMMANDS = [
        'ScanCommand' => 'analyse',
        'PurgeEventsCommand' => 'housekeeping',
    ];

    private const LISTENERS = [
        'StageTwoRequestListener' => 'pro',            // StageTwoRequestProtection short-circuits unless Pro
        'AdaptiveChallengeListener' => 'pro',          // AdaptiveChallengeService::available()
        'BackendLoginProtectionListener' => 'pro',     // ProtectionGate::enforcesBlocks()
        'ManualSourceBlockListener' => 'pro',          // ProtectionGate::manualBlockFor() → enforcesBlocks()
        'BackendSessionSecurityListener' => 'pro',     // ProtectionGate::proLicensed()
        'SecurityHeaderResponseListener' => 'pro',     // EntitlementPolicy::isPro()
        'PhpVersionHeaderListener' => 'pro',
        'BackendLoginListener' => 'analysis-input',    // records login events: Free's login analysis
        'DeferredSignalListener' => 'licence',         // only sends signals armed by a licensed surface
        'LicencePanelListener' => 'licence',
    ];

    /**
     * @param array<string, string> $map
     *
     * @return list<string>
     */
    private function classesIn(string $dir): array
    {
        return array_map(static fn (string $f): string => basename($f, '.php'), glob(self::SRC.'/'.$dir.'/*.php') ?: []);
    }

    private function source(string $relative): string
    {
        return (string) file_get_contents(self::SRC.'/'.$relative);
    }

    public function testEverySurfaceHasALicenceDecision(): void
    {
        $classified = [
            'Controller/Backend' => array_keys(self::CONTROLLERS),
            'Cron' => array_keys(self::CRONS),
            'Command' => array_keys(self::COMMANDS),
            'EventListener' => array_keys(self::LISTENERS),
        ];

        foreach ($classified as $dir => $known) {
            $found = $this->classesIn($dir);
            sort($found);
            sort($known);

            self::assertSame($known, $found, $dir.' changed: classify the new surface for licensing in '.self::class);
        }
    }

    public function testEveryRoutedControllerIsClassified(): void
    {
        $routes = (string) file_get_contents(self::SRC.'/Resources/config/routes.yaml');
        preg_match_all('/controller:\s*Vtinnovations\\\\ContaoSecuritySuite\\\\Controller\\\\(?:Backend\\\\)?(\w+)/', $routes, $m);

        foreach (array_unique($m[1]) as $controller) {
            self::assertTrue(
                isset(self::CONTROLLERS[$controller]) || 'RecordDeliveryController' === $controller,
                $controller.' is routed but has no licence classification',
            );
        }
    }

    public function testEveryProControllerChecksTheProEntitlementOnTheServer(): void
    {
        foreach (self::CONTROLLERS as $controller => $need) {
            $source = $this->source('Controller/Backend/'.$controller.'.php');

            if ('pro' === $need) {
                self::assertMatchesRegularExpression('/entitlement->(isPro\(\)|allows\()/', $source, $controller);
                self::assertStringContainsString('AccessDeniedException', $source, $controller);
            } else {
                self::assertStringContainsString('entitlement->canAnalyse()', $source, $controller);
                self::assertStringNotContainsString('isPro()', $source, $controller);
            }
        }
    }

    public function testTheUpdaterEndpointIsAnonymousByNecessityButCryptographicallyGated(): void
    {
        $controller = $this->source('Controller/RecordDeliveryController.php');

        self::assertStringContainsString('DeliveryAuthenticator', $controller);
        self::assertStringNotContainsString('EntitlementPolicy', $controller, 'a revoked or expired installation must still be able to receive an update');
        self::assertStringNotContainsString('Security $security', $controller, 'no CMS session is involved');
    }

    public function testProCronsAndListenersMeetTheLicenceThroughAGatedService(): void
    {
        self::assertMatchesRegularExpression('/function processPending[^{]*\{\s*(?:\/\/[^\n]*\n\s*)*if \(!\$this->entitlement->isPro\(\)\)/', $this->source('Protection/ExternalEnforcementService.php'));
        self::assertMatchesRegularExpression('/function processPending[^{]*\{\s*(?:\/\/[^\n]*\n\s*)*if \(!\$this->entitlement->isPro\(\)\)/', $this->source('Protection/ThreatIntelligenceService.php'));
        self::assertStringContainsString('!$this->gate->proLicensed()', $this->source('EventListener/BackendSessionSecurityListener.php'));
        self::assertStringContainsString('$this->entitlement->isPro()', $this->source('Protection/StageTwoRequestProtection.php'));
        self::assertStringContainsString('$this->entitlement->isPro()', $this->source('Protection/AdaptiveChallengeService.php'));
        self::assertStringContainsString('enforcesBlocks()', $this->source('EventListener/BackendLoginProtectionListener.php').$this->source('Protection/ProtectionGate.php'));
    }

    public function testNoDocumentOrTemplateStillSaysNoLicenceMeansFree(): void
    {
        $stale = [
            '/no (valid )?(pro )?licen[cs]e\s*(is|=|resolves to|→)\s*(\*\*)?free\b/i',
            '/kein(e)? (gültige )?(pro-)?lizenz\s*(ist|=|ergibt|→)\s*(\*\*)?free\b/i',
            '/keine aktive lizenz \| .* \| free \|$/mi',
            '/no active licence \| .* \| free \|$/mi',
            '/fall(back)? (back )?to free\b(?! feature)/i',
        ];
        $paths = array_merge(
            glob(__DIR__.'/../../README*.md') ?: [],
            glob(__DIR__.'/../../Documentation/*.md') ?: [],
            glob(__DIR__.'/../../contao/templates/*.twig') ?: [],
            glob(__DIR__.'/../../contao/templates/security_suite/*.twig') ?: [],
        );

        foreach ($paths as $path) {
            $text = (string) file_get_contents($path);

            foreach ($stale as $pattern) {
                self::assertDoesNotMatchRegularExpression($pattern, $text, basename($path).' still describes "no licence = Free"');
            }
        }
    }
}
