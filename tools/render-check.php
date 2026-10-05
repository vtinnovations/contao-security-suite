<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 *
 * Development helper: compiles and renders every backend Twig template with
 * lightweight Contao runtime stand-ins. It catches template syntax errors,
 * missing variables and broken @Contao/... references without a booted kernel.
 * The dashboard is rendered twice (populated + empty fixture) so the honest
 * empty states are exercised too.
 */

declare(strict_types=1);

use Twig\Environment;
use Twig\Loader\FilesystemLoader;
use Twig\TwigFunction;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardPresenter;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Presentation\SvgGeometry;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\DashboardDataFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;

$root = \dirname(__DIR__);
require $root.'/vendor/autoload.php';

$templateDir = $root.'/contao/templates';
$errors = [];

if (!is_file($templateDir.'/.twig-root')) {
    fwrite(STDERR, "Missing contao/templates/.twig-root.\n");
    exit(1);
}

$rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($templateDir, FilesystemIterator::SKIP_DOTS));
foreach ($rii as $file) {
    if (!$file->isFile() || !str_ends_with($file->getFilename(), '.html.twig')) {
        continue;
    }
    if (preg_match_all('~@Contao/([A-Za-z0-9_./-]+\.html\.twig)~', (string) file_get_contents($file->getPathname()), $m)) {
        foreach (array_unique($m[1]) as $ref) {
            if (!is_file($templateDir.'/'.$ref)) {
                $errors[] = \sprintf('%s references @Contao/%s which does not exist', $file->getFilename(), $ref);
            }
        }
    }
}

$loader = new FilesystemLoader();
$loader->addPath($templateDir, 'Contao');
$twig = new Environment($loader, ['strict_variables' => true, 'autoescape' => 'html']);
$twig->addFunction(new TwigFunction('path', static fn (string $n, array $p = []): string => '/contao?'.http_build_query($p)));
$twig->addGlobal('contao', new class() { public string $request_token = 'stub-token'; });

$GLOBALS['TL_LANG'] = [];
require $root.'/contao/languages/en/default.php';
require $root.'/contao/languages/en/modules.php';
$labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

$tabsFor = static fn (SecuritySuiteModule $current): array => array_map(
    static fn (SecuritySuiteModule $m): array => [
        'key' => $m->value, 'icon' => $m->icon(),
        'label' => $GLOBALS['TL_LANG']['MSC']['securitySuite']['tabs'][$m->value]
            ?? ($GLOBALS['TL_LANG']['MOD'][$m->value][0] ?? $m->value),
        'active' => $m === $current,
    ],
    SecuritySuiteModule::cases(),
);

$presenter = new DashboardPresenter(new SvgGeometry(), new FrozenClock());
$assertOneActiveTab = static function (string $html, string $label) use (&$errors): void {
    if (1 !== substr_count($html, 'secsuite-tabs__item is-active')) {
        $errors[] = $label.': expected exactly one active tab';
    }
};

// dashboard variants: populated/empty, and Free (locked "Fix all" + edition badge) / Pro.
$dashVariants = [
    'populated' => [DashboardDataFactory::populated(), []],
    'empty' => [DashboardDataFactory::empty(), []],
    'free' => [DashboardDataFactory::populated(), ['licencePro' => false, 'licence' => $labels['licence'], 'settingsUrl' => '/contao?do=settings']],
    'pro' => [DashboardDataFactory::populated(), ['licencePro' => true, 'licence' => $labels['licence'], 'settingsUrl' => '/contao?do=settings']],
];

foreach ($dashVariants as $variant => [$data, $extra]) {
    try {
        $view = $presenter->present($data);
        $html = $twig->render('@Contao/be_security_suite_dashboard.html.twig', [
            'securitySuite' => $view, 'data' => $view->data, 'charts' => $view->charts,
            'labels' => $labels, 'moduleKey' => 'security_suite_dashboard',
            'tabs' => $tabsFor(SecuritySuiteModule::Dashboard),
            'pageTitle' => $labels['dashboard']['title'], 'pageSubtitle' => $labels['dashboard']['subtitle'],
            'selectedRange' => '7d', 'isDemoData' => false,
        ] + $extra);
        printf("dashboard (%-9s): rendered %d bytes\n", $variant, \strlen($html));
        $assertOneActiveTab($html, 'dashboard/'.$variant);
        if ('free' === $variant && !str_contains($html, 'secsuite-btn--locked')) {
            $errors[] = 'dashboard/free: expected the locked "Fix all" control';
        }
        if ('pro' === $variant && str_contains($html, 'secsuite-btn--locked')) {
            $errors[] = 'dashboard/pro: must not show the locked "Fix all" control';
        }
    } catch (Throwable $e) {
        $errors[] = 'dashboard/'.$variant.': '.$e->getMessage().' ('.basename($e->getFile()).':'.$e->getLine().')';
    }
}

foreach (SecuritySuiteModule::sections() as $module) {
    if ($module->isImplemented()) {
        continue; // rendered from its own template below
    }
    $meta = $labels['sections']['meta'][$module->value] ?? [];
    $name = $labels['sections']['name'][$module->value] ?? $module->value;
    $disc = $module->discipline()->value;
    try {
        $html = $twig->render('@Contao/be_security_suite_section.html.twig', [
            'moduleKey' => $module->value, 'icon' => $module->icon(), 'discipline' => $disc,
            'labels' => $labels, 'meta' => $meta, 'tabs' => $tabsFor($module),
            'pageTitle' => $meta['title'] ?? $name,
            'pageSubtitle' => $meta['summary'] ?? $labels['sections']['plannedSummary'],
            'pageBadges' => [
                ['label' => $name, 'icon' => $module->icon(), 'token' => null],
                ['label' => $labels['discipline']['name'][$disc] ?? $disc, 'icon' => 'discipline-'.$disc, 'token' => 'info'],
            ],
        ]);
        $assertOneActiveTab($html, $module->value);
        printf("%-24s: rendered %d bytes\n", $module->value, \strlen($html));
    } catch (Throwable $e) {
        $errors[] = $module->value.': '.$e->getMessage().' ('.basename($e->getFile()).':'.$e->getLine().')';
    }
}

/*
 * The Free-edition "Pro required" screen a locked module shows instead of its
 * real content (SecuritySuitePageTrait::guardPro). Rendered here for one locked
 * section so its template + the reusable _pro_required partial are exercised.
 */
try {
    $lockedModule = SecuritySuiteModule::Issues;
    $lockedTabs = array_map(
        static fn (array $t): array => $t + ['locked' => 'security_suite_dashboard' !== $t['key']],
        $tabsFor($lockedModule),
    );
    $licence = $labels['licence'] ?? [];
    $sectionName = $labels['tabs'][$lockedModule->value] ?? $lockedModule->value;
    $html = $twig->render('@Contao/be_security_suite_locked.html.twig', [
        'labels' => $labels,
        'licence' => $licence,
        'tabs' => $lockedTabs,
        'moduleKey' => $lockedModule->value,
        'sectionName' => $sectionName,
        'statusKey' => 'unlicensed',
        'statusLabel' => $licence['status']['unlicensed'] ?? 'Free',
        'settingsUrl' => '/contao?do=settings',
        'pageTitle' => $sectionName,
        'pageSubtitle' => $licence['lockedSubtitle'] ?? 'Pro',
        'pageBadges' => [
            ['label' => $sectionName, 'icon' => $lockedModule->icon(), 'token' => null],
            ['label' => $licence['proTag'] ?? 'Pro', 'icon' => 'discipline-protect', 'token' => 'warn'],
        ],
    ]);
    if (!str_contains($html, 'secsuite-tabs__item is-locked')) {
        $errors[] = 'be_security_suite_locked: expected locked tabs in the tab bar';
    }
    printf("%-24s: rendered %d bytes\n", 'be_security_suite_locked', \strlen($html));
} catch (Throwable $e) {
    $errors[] = 'be_security_suite_locked: '.$e->getMessage().' ('.basename($e->getFile()).':'.$e->getLine().')';
}

/*
 * Security Issues / Events / Login Security are rendered from real view models
 * built by their services against an in-memory SQLite database — both a
 * populated variant and a fresh-install (empty) variant, so the honest empty
 * states are exercised too.
 */
$makeServices = static function (bool $populated): array {
    $connection = \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::create();
    $clock = new FrozenClock(new DateTimeImmutable('2026-08-29 09:32:00'));

    $historyRepo = new \Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository($connection, $clock);
    $findingRepo = new \Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository($connection, $clock, $historyRepo);
    $eventRepo = new \Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository($connection, $clock);
    $userLookup = new \Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup($connection);

    if ($populated) {
        \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addUser($connection, 'admin', admin: true, twoFactor: false, lastLogin: (new DateTimeImmutable('2026-08-28'))->getTimestamp());
        \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addUser($connection, 'editor', twoFactor: true);
        \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addUser($connection, 'olduser', disabled: true);

        for ($n = 0; $n < 22; ++$n) {
            $clock->set('+3 minutes');
            $eventRepo->recordFailedBackendLogin('admin', 1, true, true, '203.0.113.'.($n % 3), 'curl/8.4', 'contao_backend');
        }
        $eventRepo->recordSuccessfulBackendLogin('admin', 1, true, '203.0.113.1', 'Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120', 'contao_backend');
        $eventRepo->recordEvent(\Vtinnovations\ContaoSecuritySuite\Enum\EventType::ScanCompleted, \Vtinnovations\ContaoSecuritySuite\Enum\Severity::Info, 'info', 'scan', 'Security audit scan completed');

        $input = static fn (string $key, \Vtinnovations\ContaoSecuritySuite\Enum\Severity $sev): \Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput => new \Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput(
            $key, 'authentication', $sev, 'Finding '.$key, 'This configuration weakens backend authentication.', ['observed value X', 'expected value Y'], 'tl_user', scoreWeight: 20,
        );
        $findingRepo->syncFromScan([
            $input('authentication.backend_2fa', \Vtinnovations\ContaoSecuritySuite\Enum\Severity::High),
            $input('server.app_debug', \Vtinnovations\ContaoSecuritySuite\Enum\Severity::Medium),
            new \Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput(
                'suite.hardening', 'monitoring', \Vtinnovations\ContaoSecuritySuite\Enum\Severity::Low,
                'Security event retention is short', 'Security events are retained for only 14 days.',
                ['event_retention_days = 14 (recommended: at least 30)'], 'Security Suite settings',
                \Vtinnovations\ContaoSecuritySuite\Enum\RemediationType::Automatic, 5,
            ),
        ], 1);
        // One finding applied but not yet observable — exercises the "remediation pending" detail.
        $findingRepo->markRemediationPending(3, 'admin', 'The PHP configuration was written; the next scan confirms it.');
        $findingRepo->applyManualStatus(2, \Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus::RiskAccepted, 'admin', 'Accepted until the next deployment window.', new DateTimeImmutable('2026-09-30'));

        $rootA = \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addRoot($connection, 'example.com', csp: true, title: 'English Website', cspPolicy: "default-src 'self'; frame-src 'self' https://www.youtube-nocookie.com");
        \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase::addRoot($connection, 'example.de', title: 'Hauptseite', language: 'de');
        $connection->insert('tl_secsuite_csp_config', [
            'pageId' => $rootA, 'managed' => 1, 'includeBaseline' => 1,
            'presets' => json_encode([['id' => 'youtube', 'options' => []], ['id' => 'google-fonts', 'options' => []], ['id' => 'inline-style-attributes', 'options' => []]]),
            'customRules' => 'connect-src https://api.example.com', 'compiledPolicy' => "default-src 'self'",
            'updatedBy' => 'admin', 'appliedAt' => $clock->now()->getTimestamp(),
        ]);
    }

    $cspBuilder = new \Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder(
        new \Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry(),
        new \Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser(),
        new \Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator(new \Contao\CoreBundle\Csp\CspParser(new \Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager())),
    );

    $root = \dirname(__DIR__);
    $snapshotRepo = new \Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository($connection, $clock);
    $siteRoots = new \Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider($connection);
    $settings = \Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory::create($connection, $clock, $root);
    $fileScope = new \Vtinnovations\ContaoSecuritySuite\Files\FileScanScope($root, $settings);
    $fileBaseline = new \Vtinnovations\ContaoSecuritySuite\Files\FileBaselineRepository($connection, $clock);
    $scanRepo = new \Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository($connection, $clock);
    $iniReader = new \Vtinnovations\ContaoSecuritySuite\System\PhpIniReader();
    $requestStack = new \Symfony\Component\HttpFoundation\RequestStack();
    $systemInspector = new \Vtinnovations\ContaoSecuritySuite\System\SystemInspector($requestStack, $connection, $iniReader, 'prod', false, $root);
    $systemOverview = new \Vtinnovations\ContaoSecuritySuite\System\SystemOverview($systemInspector, $scanRepo, $findingRepo);
    $reportBuilder = new \Vtinnovations\ContaoSecuritySuite\Reports\ReportBuilder(
        $scanRepo, $findingRepo, $eventRepo,
        new \Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats($connection, $clock, false),
        $siteRoots,
        new \Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository($connection, $clock),
        $snapshotRepo, $systemOverview,
        new \Vtinnovations\ContaoSecuritySuite\Reports\ComplianceMapper(),
        $settings, $clock,
    );

    if ($populated) {
        $settings->update(['event_retention_days' => '14'], 'fixture');
    }

    // ---- one-click remediation wiring ----
    $checkRegistry = new \Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry([]);
    $scanRunner = new \Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner(
        $checkRegistry, new \Vtinnovations\ContaoSecuritySuite\Scan\ScoringService(), $scanRepo, $findingRepo, $eventRepo, $clock,
    );
    $cspConfigRepoR = new \Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository($connection, $clock);
    $headerConfigRepoR = new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository($connection, $clock);
    $headerPresetsR = new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry();
    $remediationRegistry = new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry([
        new \Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SuiteSettingRemediationHandler($settings),
        new \Vtinnovations\ContaoSecuritySuite\Remediation\Handler\HeaderRemediationHandler(
            $siteRoots, $headerConfigRepoR,
            new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator($headerConfigRepoR, $siteRoots, $headerPresetsR, $eventRepo, $clock),
            $headerPresetsR,
        ),
        new \Vtinnovations\ContaoSecuritySuite\Remediation\Handler\CspReportingRemediationHandler(
            $siteRoots, $cspConfigRepoR,
            new \Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator(new \Contao\CoreBundle\Csp\CspParser(new \Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager())),
            new \Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator(
                $connection, $siteRoots, $cspBuilder, $cspConfigRepoR,
                new \Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository($connection, $clock),
                $eventRepo, $clock,
            ),
        ),
    ], new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog());
    $coordinator = new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator(
        $findingRepo, $remediationRegistry,
        new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier($checkRegistry),
        new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHistoryRepository($connection, $clock),
        new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationLock($snapshotRepo, $clock),
        $scanRunner, $eventRepo, $connection,
        guidance: new \Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceRegistry([
            // A stand-in source so the templates render concrete steps, a reason and deep links.
            new class() implements \Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource {
                public function supports(string $checkKey): bool
                {
                    return \in_array($checkKey, ['authentication.backend_2fa', 'server.app_debug'], true);
                }

                public function guide(\Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord $finding): \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance
                {
                    return new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance(
                        ['Step one: do this.', 'Step two: then that.'],
                        '/contao?do=user',
                        'configureTwoFactor',
                        'Why the suite cannot do this itself.',
                        [['label' => 'Open user "root"', 'url' => '/contao?do=user&act=edit&id=1']],
                    );
                }
            },
        ]),
    );
    $remediationInsight = new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight($findingRepo, $remediationRegistry);

    return [
        'coordinator' => $coordinator,
        'remediationInsight' => $remediationInsight,
        'coordinator' => $coordinator,
        'findingRepo' => $findingRepo,
        'system' => $systemOverview,
        'settings' => new \Vtinnovations\ContaoSecuritySuite\Settings\SettingsOverview(
            $settings,
            new \Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema(90),
            new \Vtinnovations\ContaoSecuritySuite\Settings\SettingsChangeLog($connection, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Settings\SettingsRepository($connection, $clock),
            $root,
        ),
        'reports' => new \Vtinnovations\ContaoSecuritySuite\Reports\ReportsOverview($reportBuilder, $scanRepo, $findingRepo),
        'issues' => new \Vtinnovations\ContaoSecuritySuite\Issues\FindingListService($findingRepo, $historyRepo, $clock, $coordinator, $remediationInsight),
        'events' => new \Vtinnovations\ContaoSecuritySuite\Events\EventFeedService($eventRepo, $clock),
        'headers' => new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderOverview(
            $siteRoots,
            new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository($connection, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry(),
            new \Vtinnovations\ContaoSecuritySuite\Headers\HeaderConflictAnalyzer(),
            $snapshotRepo,
            new \Vtinnovations\ContaoSecuritySuite\Site\HstsState(null),
        ),
        'users' => new \Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview(
            new \Vtinnovations\ContaoSecuritySuite\Users\BackendAccountDirectory($connection, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Users\BackendGroupDirectory($connection),
            new \Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats($connection, $clock, false),
            $eventRepo,
            $clock,
        ),
        'files' => new \Vtinnovations\ContaoSecuritySuite\Files\FileSecurityOverview(
            new \Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner(
                new \Vtinnovations\ContaoSecuritySuite\Files\FilesystemScanner($fileScope),
                new \Vtinnovations\ContaoSecuritySuite\Files\FileThreatAnalyzer($fileScope),
                new \Vtinnovations\ContaoSecuritySuite\Files\FileClassifier(),
                $fileBaseline,
                new \Vtinnovations\ContaoSecuritySuite\Files\HttpExposureProbe($siteRoots),
                $snapshotRepo,
                $settings,
                $clock,
            ),
            $fileBaseline,
        ),
        'extensions' => new \Vtinnovations\ContaoSecuritySuite\Extensions\ExtensionSecurityOverview(
            new \Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory($root),
            new \Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer($root),
            new \Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit(
                new \Vtinnovations\ContaoSecuritySuite\Extensions\ComposerAuditRunner($root),
                $snapshotRepo,
                $eventRepo,
                $settings,
                $clock,
            ),
        ),
        'csp' => new \Vtinnovations\ContaoSecuritySuite\Csp\CspOverview(
            new \Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider($connection),
            new \Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository($connection, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository($connection, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry(),
            $cspBuilder,
        ),
        'login' => new \Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSecurityOverview(
            $eventRepo,
            new \Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatAnalyzer($eventRepo, $userLookup, $clock),
            new \Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatNarrator(),
            new \Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSuccessAnalyzer($eventRepo, $clock),
            new \Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginTrendService($eventRepo, $clock),
            new \Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats($connection, $clock, false),
            new \Vtinnovations\ContaoSecuritySuite\Security\BackendUserDirectory($connection, $clock),
            $userLookup,
            $clock,
        ),
        'clock' => $clock,
    ];
};

foreach (['populated', 'empty'] as $variant) {
    $svc = $makeServices('populated' === $variant);

    // On the populated run also exercise the deep-linked detail path.
    $issueParams = 'populated' === $variant ? ['finding' => '1'] : [];
    $eventParams = 'populated' === $variant ? ['event' => '1'] : [];

    $screens = [
        'security_suite_issues' => [
            'template' => '@Contao/be_security_suite_issues.html.twig',
            'view' => $svc['issues']->list(\Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria::fromRequest($issueParams)),
            'title' => $labels['issuesPage']['title'],
        ],
        'security_suite_issues_plan' => [
            'template' => '@Contao/be_security_suite_issues.html.twig',
            'view' => $svc['issues']->list(\Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria::fromRequest(['remediate' => 'plan', 'status' => 'open'])),
            'title' => $labels['issuesPage']['title'],
            'moduleKey' => 'security_suite_issues',
        ],
        'security_suite_events' => [
            'template' => '@Contao/be_security_suite_events.html.twig',
            'view' => $svc['events']->feed($eventParams),
            'title' => $labels['eventsPage']['title'],
        ],
        'security_suite_login' => [
            'template' => '@Contao/be_security_suite_login.html.twig',
            'view' => $svc['login']->build(),
            'title' => $labels['loginPage']['title'],
        ],
        'security_suite_csp' => [
            'template' => '@Contao/be_security_suite_csp.html.twig',
            'view' => $svc['csp']->build(null),
            'title' => $labels['cspPage']['title'],
        ],
        'security_suite_headers' => [
            'template' => '@Contao/be_security_suite_headers.html.twig',
            'view' => $svc['headers']->build(null),
            'title' => $labels['headersPage']['title'],
        ],
        'security_suite_users' => [
            'template' => '@Contao/be_security_suite_users.html.twig',
            'view' => $svc['users']->build(\Vtinnovations\ContaoSecuritySuite\Users\UserListCriteria::fromRequest([])),
            'title' => $labels['usersPage']['title'],
        ],
        'security_suite_files' => [
            'template' => '@Contao/be_security_suite_files.html.twig',
            'view' => $svc['files']->build(null),
            'title' => $labels['filesPage']['title'],
        ],
        'security_suite_extensions' => [
            'template' => '@Contao/be_security_suite_extensions.html.twig',
            'view' => $svc['extensions']->build('populated' === $variant ? 'dependencies' : null),
            'title' => $labels['extensionsPage']['title'],
        ],
        'security_suite_system' => [
            'template' => '@Contao/be_security_suite_system.html.twig',
            'view' => $svc['system']->build(),
            'title' => $labels['systemPage']['title'],
        ],
        'security_suite_reports' => [
            'template' => '@Contao/be_security_suite_reports.html.twig',
            'view' => $svc['reports']->build(\Vtinnovations\ContaoSecuritySuite\Reports\ReportRequest::fromRequest(
                'populated' === $variant ? ['type' => 'findings', 'mode' => 'technical'] : [],
                new DateTimeImmutable('2026-08-31 09:00:00'),
            )),
            'title' => $labels['reportsPage']['title'],
        ],
        'security_suite_settings' => [
            'template' => '@Contao/be_security_suite_settings.html.twig',
            'view' => $svc['settings']->build(),
            'title' => $labels['settingsPage']['title'],
        ],
    ];

    foreach ($screens as $key => $screen) {
        $moduleKey = $screen['moduleKey'] ?? $key;
        $module = SecuritySuiteModule::from($moduleKey);

        // Section screens get the same section-remediation context the module supplies at runtime,
        // so _section_issues + _remediation_result + the shared confirmation dialog are exercised.
        $sectionContext = [];
        if ($module->ownsFindings()) {
            $sectionContext = [
                'sectionKey' => $module->value,
                'sectionCounts' => $svc['remediationInsight']->forSection($module),
                'sectionPlan' => $svc['coordinator']->buildSectionPlan($module),
                'sectionPlanCategory' => $module->findingCategories()[0] ?? null,
                'remediationResult' => 'populated' === $variant ? ['fixed' => 3, 'failed' => 1, 'manual' => 1, 'section' => $module->value] : null,
            ];
        }

        // The Login screen additionally renders the Active Protection panel (_protection.html.twig).
        $extra = [];
        if (SecuritySuiteModule::Login === $module || SecuritySuiteModule::Dashboard === $module) {
            $now = time();
            $sampleBlock = new \Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRecord(
                1, '203.0.113.9', null, 'ip', 'source_ip', '30 failed backend logins from this source',
                'auto', null, null, false, 'active', $now - 600, $now + 1800, $now - 30, null, null, null, 30, 12, 0,
            );
            $extra['protection'] = new \Vtinnovations\ContaoSecuritySuite\Protection\ProtectionView(
                pro: true,
                enabled: true,
                autoBlock: true,
                attackMode: 'populated' === $variant,
                trustedCount: 1,
                activeBlockCount: 'populated' === $variant ? 1 : 0,
                blocksLast24h: 'populated' === $variant ? 3 : 0,
                activeBlocks: 'populated' === $variant ? [$sampleBlock] : [],
                recentAutoBlocks: 'populated' === $variant ? [$sampleBlock] : [],
                suspiciousSourceCount: 'populated' === $variant ? 1 : 0,
                currentAdminIp: '198.51.100.1',
                currentAdminIpTrusted: false,
                storeAvailable: true,
            );
        }

        try {
            $html = $twig->render($screen['template'], [
                'view' => $screen['view'],
                'labels' => $labels,
                'moduleKey' => $moduleKey,
                'tabs' => $tabsFor($module),
                'pageTitle' => $screen['title'],
                'pageSubtitle' => 'Rendered by tools/render-check.php',
                'trendRange' => '7d',
            ] + $sectionContext + $extra);
            $assertOneActiveTab($html, $key.'/'.$variant);
            if ('security_suite_issues' === $key && 'populated' === $variant) {
                // The remediation detail must show concrete steps, the reason, the deep link and the pending state.
                foreach (['Step one: do this.', 'Why the suite cannot do this itself.', '/contao?do=user&amp;act=edit&amp;id=1'] as $needle) {
                    if (!str_contains($html, $needle)) {
                        $errors[] = $key.'/'.$variant.': remediation detail is missing "'.$needle.'"';
                    }
                }

                // The finding that was applied but is not yet observable shows its pending state, the
                // proof that is still awaited and the rollback — rendered through the real partial.
                $pendingFinding = $svc['findingRepo']->find(3);
                $pendingHtml = $twig->render('@Contao/security_suite/_issue_actions.html.twig', [
                    'f' => $pendingFinding,
                    'labels' => $labels,
                    'baseParams' => [],
                    'remediation' => $svc['coordinator']->previewFinding(3),
                ]);
                foreach (['Applied — awaiting confirmation.', 'the next audit scan resolves this finding'] as $needle) {
                    if (!str_contains(strtolower($pendingHtml), strtolower($needle))) {
                        $errors[] = $key.'/'.$variant.': the pending detail is missing "'.$needle.'"';
                    }
                }
            }
            if ($module->ownsFindings() && 'populated' === $variant && !str_contains($html, 'secsuite-sectionissues') && !str_contains($html, 'secsuite-sectionissues--clear')) {
                $errors[] = $key.'/'.$variant.': expected the section issue summary';
            }
            printf("%-24s (%-9s): rendered %d bytes\n", $key, $variant, \strlen($html));
        } catch (Throwable $e) {
            $errors[] = $key.'/'.$variant.': '.$e->getMessage().' ('.basename($e->getFile()).':'.$e->getLine().')';
        }
    }

    // The standalone print-friendly report page (rendered by the export controller).
    try {
        $reportView = $svc['reports']->build(\Vtinnovations\ContaoSecuritySuite\Reports\ReportRequest::fromRequest(
            ['type' => 'current_security', 'mode' => 'executive'],
            new DateTimeImmutable('2026-08-31 09:00:00'),
        ))->report;
        $printHtml = $twig->render('@Contao/be_security_suite_report_print.html.twig', ['view' => $reportView]);
        printf("%-24s (%-9s): rendered %d bytes\n", 'report_print', $variant, \strlen($printHtml));
    } catch (Throwable $e) {
        $errors[] = 'report_print/'.$variant.': '.$e->getMessage().' ('.basename($e->getFile()).':'.$e->getLine().')';
    }
}

if ([] !== $errors) {
    fwrite(STDERR, implode(PHP_EOL, $errors).PHP_EOL);
    exit(1);
}

fwrite(STDOUT, "Template render check passed (dashboard, 7 roadmap screens, Issues/Events/Login/CSP populated + empty).\n");
