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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

/**
 * Every state-changing / data-exporting Security Suite endpoint must be a
 * non-GET, backend-scoped, token-checked route. Anonymous or unprotected access
 * to security operations is not allowed (#38, #39).
 */
final class RoutingTest extends TestCase
{
    /**
     * @return array<string, array<string, mixed>>
     */
    private function routes(): array
    {
        return Yaml::parseFile(__DIR__.'/../../src/Resources/config/routes.yaml');
    }

    /**
     * @dataProvider guardedRoutes
     */
    public function testEndpointIsPostBackendAndTokenChecked(string $name): void
    {
        $route = $this->routes()[$name] ?? null;

        self::assertIsArray($route, $name.' must be defined');
        self::assertSame(['POST'], $route['methods'], $name.' must be POST only');
        self::assertSame('backend', $route['defaults']['_scope'], $name.' must be backend-scoped');
        self::assertTrue($route['defaults']['_token_check'], $name.' must enforce the request token');
    }

    public static function guardedRoutes(): array
    {
        return [
            'run scan' => ['contao_security_suite_scan_run'],
            'finding action' => ['contao_security_suite_finding_action'],
            'events export' => ['contao_security_suite_events_export'],
            'csp action' => ['contao_security_suite_csp_action'],
            'headers action' => ['contao_security_suite_headers_action'],
            'files baseline' => ['contao_security_suite_files_baseline'],
            'settings save' => ['contao_security_suite_settings_save'],
            'report export' => ['contao_security_suite_report_export'],
            'remediation finding' => ['contao_security_suite_remediation_finding'],
            'remediation bulk' => ['contao_security_suite_remediation_bulk'],
            'file action' => ['contao_security_suite_file_action'],
            'protection action' => ['contao_security_suite_protection_action'],
        ];
    }

    public function testRemediationRoutesWhitelistTheirSegments(): void
    {
        $finding = $this->routes()['contao_security_suite_remediation_finding'];
        self::assertSame('\d+', $finding['requirements']['id']);
        self::assertSame('fix|rollback', $finding['requirements']['op']);

        $bulk = $this->routes()['contao_security_suite_remediation_bulk'];
        self::assertSame('global|section', $bulk['requirements']['scope']);
    }

    public function testReportExportRouteWhitelistsTheFormatSegment(): void
    {
        $route = $this->routes()['contao_security_suite_report_export'];

        self::assertSame('csv|print', $route['requirements']['format']);
    }

    public function testHeaderActionRouteWhitelistsTheSiteAndActionSegments(): void
    {
        $route = $this->routes()['contao_security_suite_headers_action'];

        self::assertSame('\d+', $route['requirements']['site']);
        self::assertSame('save|apply|disable', $route['requirements']['action']);
    }

    public function testFileBaselineRouteWhitelistsTheActionSegment(): void
    {
        $route = $this->routes()['contao_security_suite_files_baseline'];

        self::assertSame('establish|update', $route['requirements']['action']);
    }

    public function testFindingActionRouteWhitelistsTheActionSegment(): void
    {
        $route = $this->routes()['contao_security_suite_finding_action'];

        self::assertSame('\d+', $route['requirements']['id']);
        self::assertSame('ignore|accept-risk|reopen', $route['requirements']['action']);
    }

    public function testCspActionRouteWhitelistsTheSiteAndActionSegments(): void
    {
        $route = $this->routes()['contao_security_suite_csp_action'];

        self::assertSame('\d+', $route['requirements']['site']);
        self::assertSame('save|apply|disable|restore', $route['requirements']['action']);
    }

    public function testTheLicenceUpdaterRouteIsPublicUnauthenticatedAndAtItsFixedPath(): void
    {
        $route = $this->routes()['contao_security_suite_license_updater'] ?? null;

        self::assertIsArray($route, 'the V&T.ONE licence updater route must be defined');
        self::assertSame('/rest/api/v1/contao-security-suite-license-updater', $route['path']);
        self::assertSame(
            'Vtinnovations\ContaoSecuritySuite\Controller\RecordDeliveryController',
            $route['controller'],
        );
        // Server-to-server: not backend-scoped, and Contao's browser CSRF check is off (the request
        // proves itself cryptographically instead). No method restriction, so a GET reaches the
        // controller and is answered 405 rather than 404.
        self::assertSame('frontend', $route['defaults']['_scope']);
        self::assertFalse($route['defaults']['_token_check']);
        self::assertArrayNotHasKey('methods', $route);
    }

    public function testControllersAreRegisteredAsServiceArgumentsControllers(): void
    {
        $services = Yaml::parseFile(__DIR__.'/../../src/Resources/config/services.yaml', Yaml::PARSE_CUSTOM_TAGS);

        foreach ([
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\ScanController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\FindingActionController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\EventExportController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\CspController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\HeaderController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\FileBaselineController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\SettingsController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\ReportExportController',
            'Vtinnovations\ContaoSecuritySuite\Controller\Backend\RemediationController',
        ] as $controller) {
            self::assertArrayHasKey($controller, $services['services'], $controller);
            self::assertContains('controller.service_arguments', $services['services'][$controller]['tags'], $controller);
            self::assertTrue($services['services'][$controller]['public'] ?? false, $controller.' must be public');
        }
    }
}
