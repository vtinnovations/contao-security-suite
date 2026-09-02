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

namespace Vtinnovations\ContaoSecuritySuite\System;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;

/**
 * Builds the {@see SystemReport} view model from live environment data plus the
 * persisted scan/finding stores. It never runs a scan and never opens a network
 * connection — every value is a cheap local read.
 */
final class SystemOverview
{
    private const DOMAINS = [CheckCategory::CONTAO_CORE, CheckCategory::SERVER_CONFIGURATION];

    public function __construct(
        private readonly SystemInspector $inspector,
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
    ) {
    }

    public function build(): SystemReport
    {
        $latest = $this->scans->latestCompleted();
        $systemFindings = array_values(array_filter(
            $this->findings->openFindings(),
            static fn (FindingRecord $f): bool => \in_array($f->category, self::DOMAINS, true),
        ));

        return new SystemReport(
            groups: $this->groups(),
            score: $this->score($latest?->categoryScores ?? []),
            findings: $systemFindings,
            lastScanAt: $latest?->startedAt,
            attentionCount: \count($systemFindings),
        );
    }

    /**
     * @param array<string, int|null> $categoryScores
     */
    private function score(array $categoryScores): ?int
    {
        $values = [];

        foreach (self::DOMAINS as $domain) {
            if (isset($categoryScores[$domain]) && null !== $categoryScores[$domain]) {
                $values[] = (int) $categoryScores[$domain];
            }
        }

        return [] === $values ? null : (int) round(array_sum($values) / \count($values));
    }

    /**
     * @return array<string, list<SystemFact>>
     */
    private function groups(): array
    {
        $i = $this->inspector;
        $cookies = $i->sessionCookies();
        $https = $i->isHttps();
        $trusted = $i->trustedInfrastructure();
        $db = $i->database();

        return [
            'contao' => [
                SystemFact::info('Contao', $i->contaoVersion()),
                SystemFact::info('Symfony', $i->symfonyVersion()),
                SystemFact::info('Security Suite', $i->suiteVersion()),
            ],
            'php' => [
                SystemFact::info('PHP version', $i->phpVersion()),
                SystemFact::info('SAPI', $i->phpSapi()),
                $i->iniBool('expose_php')
                    ? SystemFact::warning('expose_php', 'On', 'Adds an X-Powered-By header disclosing PHP. Minor information disclosure; turn it off.')
                    : SystemFact::ok('expose_php', 'Off'),
                $i->iniBool('allow_url_include')
                    ? SystemFact::danger('allow_url_include', 'On', 'Permits remote file inclusion — a serious risk. Set allow_url_include = Off.')
                    : SystemFact::ok('allow_url_include', 'Off'),
                SystemFact::info('allow_url_fopen', $i->iniBool('allow_url_fopen') ? 'On' : 'Off', 'Contextual — many libraries need it. Not a finding on its own.'),
                SystemFact::info('memory_limit', $i->iniString('memory_limit') ?: 'not evaluated'),
                SystemFact::info('upload_max_filesize', $i->iniString('upload_max_filesize') ?: 'not evaluated'),
                SystemFact::info('file_uploads', $i->iniBool('file_uploads') ? 'On' : 'Off'),
            ],
            'environment' => [
                ($i->isProduction()
                    ? SystemFact::ok('APP_ENV', $i->environment())
                    : SystemFact::info('APP_ENV', $i->environment(), 'Expected for a dev/staging copy; confirm this is not the public production site.')),
                ($i->isProduction() && $i->isDebug()
                    ? SystemFact::danger('Debug mode', 'Enabled', 'Debug in production exposes stack traces, config and paths. Set APP_DEBUG=0.')
                    : SystemFact::ok('Debug mode', $i->isDebug() ? 'Enabled (non-prod)' : 'Disabled')),
                ($i->iniBool('display_errors') && $i->isProduction()
                    ? SystemFact::danger('display_errors', 'On (production)', 'Error output is sent to the browser. Set display_errors = Off.')
                    : SystemFact::ok('display_errors', $i->iniBool('display_errors') ? 'On (non-prod)' : 'Off')),
                ($i->iniBool('display_startup_errors') && $i->isProduction()
                    ? SystemFact::danger('display_startup_errors', 'On (production)', 'Set display_startup_errors = Off.')
                    : SystemFact::ok('display_startup_errors', $i->iniBool('display_startup_errors') ? 'On (non-prod)' : 'Off')),
            ],
            'sessions' => [
                (null === $https
                    ? SystemFact::unknown('session.cookie_secure', 'Could not determine the request scheme.')
                    : ($cookies['secure']
                        ? SystemFact::ok('session.cookie_secure', 'On')
                        : ($https
                            ? SystemFact::warning('session.cookie_secure', 'Off', 'The site is served over HTTPS but the session cookie is not marked Secure.')
                            : SystemFact::info('session.cookie_secure', 'Off', 'The current request is not HTTPS, so this cannot be assessed reliably.')))),
                $cookies['httponly']
                    ? SystemFact::ok('session.cookie_httponly', 'On')
                    : SystemFact::warning('session.cookie_httponly', 'Off', 'The session cookie is readable from JavaScript. Set session.cookie_httponly = 1.'),
                match ($cookies['samesite']) {
                    'strict', 'lax' => SystemFact::ok('session.cookie_samesite', ucfirst($cookies['samesite'])),
                    'none' => SystemFact::warning('session.cookie_samesite', 'None', 'The session cookie is sent on cross-site requests. Use Lax or Strict.'),
                    default => SystemFact::warning('session.cookie_samesite', 'Not set', 'Set session.cookie_samesite to Lax or Strict.'),
                },
                SystemFact::info('session.gc_maxlifetime', $cookies['lifetime'].'s'),
            ],
            'server' => [
                (null === $https
                    ? SystemFact::unknown('HTTPS', 'The check ran outside a request.')
                    : ($https ? SystemFact::ok('HTTPS', 'In use') : SystemFact::warning('HTTPS', 'Not in use for this request'))),
                (null !== $i->serverSoftware()
                    ? SystemFact::info('Server software', $i->serverSoftware())
                    : SystemFact::unknown('Server software')),
                match ($i->exposesServerHeader()) {
                    true => SystemFact::warning('Server header', 'Exposes a version number', 'Minor information disclosure. Hide the version in your web-server config.'),
                    false => SystemFact::ok('Server header', 'No version disclosed'),
                    default => SystemFact::unknown('Server header'),
                },
                match ($i->behindProxy()) {
                    true => SystemFact::info('Proxy context', 'Forwarded headers present on this request'),
                    false => SystemFact::info('Proxy context', 'No forwarded headers on this request'),
                    default => SystemFact::unknown('Proxy context'),
                },
                SystemFact::info('Operating system', $i->operatingSystem()),
            ],
            'trust' => [
                [] === $trusted['proxies']
                    ? SystemFact::info('Trusted proxies', 'None configured')
                    : ($i->trustsAnyProxy()
                        ? SystemFact::warning('Trusted proxies', implode(', ', $trusted['proxies']), 'A catch-all trusted-proxy range lets a client spoof its IP and scheme. Review recommended — restrict to your real proxy addresses.')
                        : SystemFact::ok('Trusted proxies', implode(', ', $trusted['proxies']))),
                [] === $trusted['hosts']
                    ? SystemFact::info('Trusted hosts', 'None configured', 'Contao/Symfony host validation is not restricted. Not a finding on its own.')
                    : SystemFact::ok('Trusted hosts', implode(', ', $trusted['hosts'])),
            ],
            'database' => [
                SystemFact::info('Driver', $db['driver']),
                SystemFact::info('Platform', $db['platform'] ?? 'not evaluated'),
                match ($db['location']) {
                    'local', 'local socket / file' => SystemFact::ok('Location', $db['location']),
                    'remote' => SystemFact::info('Location', 'Remote', 'Ensure the connection to a remote database server is encrypted (TLS).'),
                    default => SystemFact::unknown('Location'),
                },
                SystemFact::unknown('Connection TLS', 'Whether the DB connection uses TLS cannot be determined reliably from here.'),
            ],
            'filesystem' => [
                SystemFact::info('Project directory', $i->projectName()),
                SystemFact::info('Public web root', $i->publicDir()),
                match ($i->varWritable()) {
                    true => SystemFact::ok('var/ writable', 'Yes (required)'),
                    false => SystemFact::warning('var/ writable', 'No', 'Contao needs var/ writable for cache and logs.'),
                    default => SystemFact::unknown('var/ writable'),
                },
            ],
        ];
    }
}
