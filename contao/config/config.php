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

use Vtinnovations\ContaoSecuritySuite\Backend\CspModule;
use Vtinnovations\ContaoSecuritySuite\Backend\DashboardModule;
use Vtinnovations\ContaoSecuritySuite\Backend\EventsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\ExtensionsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\FilesModule;
use Vtinnovations\ContaoSecuritySuite\Backend\HeadersModule;
use Vtinnovations\ContaoSecuritySuite\Backend\IssuesModule;
use Vtinnovations\ContaoSecuritySuite\Backend\LoginModule;
use Vtinnovations\ContaoSecuritySuite\Backend\ReportsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\SectionModule;
use Vtinnovations\ContaoSecuritySuite\Backend\SettingsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\SystemModule;
use Vtinnovations\ContaoSecuritySuite\Backend\UsersModule;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/*
 * Security Suite backend navigation.
 *
 * The suite is reached through a SINGLE entry point — "Settings → Security
 * Suite" — which opens the Security Dashboard. It is registered inside Contao's
 * core `system` backend module group (the "Settings" section), next to the
 * Settings module.
 *
 * Every other section (Security Issues, Events, Login Security, and the roadmap
 * screens) is registered too — so its `do=` route resolves and Contao's
 * per-module permission check applies — but hidden from the left navigation.
 * Navigation between sections happens through the suite's own horizontal tab
 * bar rendered inside every screen.
 */
$GLOBALS['BE_MOD'][SecuritySuiteModule::GROUP] ??= [];

$callbacks = [
    SecuritySuiteModule::Dashboard->value => DashboardModule::class,
    SecuritySuiteModule::Issues->value => IssuesModule::class,
    SecuritySuiteModule::Events->value => EventsModule::class,
    SecuritySuiteModule::Login->value => LoginModule::class,
    SecuritySuiteModule::Csp->value => CspModule::class,
    SecuritySuiteModule::Headers->value => HeadersModule::class,
    SecuritySuiteModule::Users->value => UsersModule::class,
    SecuritySuiteModule::Files->value => FilesModule::class,
    SecuritySuiteModule::Extensions->value => ExtensionsModule::class,
    SecuritySuiteModule::System->value => SystemModule::class,
    SecuritySuiteModule::Reports->value => ReportsModule::class,
    SecuritySuiteModule::Settings->value => SettingsModule::class,
];

foreach (SecuritySuiteModule::cases() as $securitySuiteModule) {
    // The suite stylesheet and the shared tab-navigation script are on every
    // screen; the dashboard additionally loads its own enhancement script.
    $javascript = ['bundles/vtinnovationscontaosecuritysuite/js/security-suite.js'];

    if ($securitySuiteModule->isDashboard()) {
        $javascript[] = 'bundles/vtinnovationscontaosecuritysuite/js/dashboard.js';
    }

    $config = [
        'callback' => $callbacks[$securitySuiteModule->value] ?? SectionModule::class,
        'stylesheet' => 'bundles/vtinnovationscontaosecuritysuite/css/security-suite.css',
        'javascript' => $javascript,
    ];

    if ($securitySuiteModule->hideInBackendNavigation()) {
        $config['hideInNavigation'] = true;
    }

    $GLOBALS['BE_MOD'][SecuritySuiteModule::GROUP][$securitySuiteModule->value] = $config;
}

unset($securitySuiteModule, $javascript, $config, $callbacks);
