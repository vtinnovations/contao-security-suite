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

namespace Vtinnovations\ContaoSecuritySuite\Extensions;

use Psr\Log\LoggerInterface;
use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * Runs `composer audit --locked --format=json` against the project and parses
 * the result into an {@see AuditReport}. Uses Composer's own audit feature (the
 * FriendsOfPHP / Packagist / GitHub advisory database) — it never implements its
 * own vulnerability database.
 *
 * Network access happens here, so this is only invoked from an explicit audit
 * scan. Every failure mode (no Composer binary, offline, timeout, malformed
 * output) becomes AuditReport::UNAVAILABLE / FAILED — never a false "healthy".
 */
final class ComposerAuditRunner
{
    private const TIMEOUT_SECONDS = 90;

    public function __construct(
        private readonly string $projectDir,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function run(int $now, bool $networkEnabled = true): AuditReport
    {
        $locked = is_file(rtrim($this->projectDir, '/').'/composer.lock');
        $command = $this->command($locked);

        if (null === $command) {
            return AuditReport::unavailable('No Composer executable was found on this server (checked PATH and composer.phar).', $now);
        }

        $env = [
            'COMPOSER_NO_INTERACTION' => '1',
            'COMPOSER_DISABLE_XDEBUG_WARN' => '1',
        ];

        if (!$networkEnabled) {
            // Composer respects this — it uses only the locally cached advisory
            // data. No JSON back => reported honestly as "could not run".
            $env['COMPOSER_DISABLE_NETWORK'] = '1';
        }

        $process = new Process($command, $this->projectDir, $env);
        $process->setTimeout(self::TIMEOUT_SECONDS);

        try {
            $process->run();
        } catch (ProcessTimedOutException $e) {
            return AuditReport::unavailable('The Composer audit timed out after '.self::TIMEOUT_SECONDS.' seconds (usually a slow or blocked network).', $now);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite Composer audit could not be started.', ['message' => $e->getMessage()]);

            return AuditReport::unavailable('The Composer audit could not be started: '.$e->getMessage(), $now);
        }

        $stdout = trim($process->getOutput());
        $decoded = json_decode($stdout, true);

        if (!\is_array($decoded)) {
            // `composer audit` exits non-zero when advisories are found, but with
            // --format=json it still prints JSON. No JSON at all => it could not
            // reach the advisory database.
            $stderr = trim($process->getErrorOutput());
            $this->logger?->info('Security Suite Composer audit returned no JSON.', ['exit' => $process->getExitCode(), 'stderr' => mb_substr($stderr, 0, 500)]);

            return AuditReport::unavailable(
                '' !== $stderr && str_contains(strtolower($stderr), 'could not')
                    ? 'The Composer audit could not reach the advisory database (offline or blocked).'
                    : 'The Composer audit produced no readable result.',
                $now,
            );
        }

        return new AuditReport(
            AuditReport::COMPLETED,
            $this->parseAdvisories($decoded),
            $locked ? 'Composer audit completed (locked).' : 'Composer audit completed against the installed packages (no composer.lock).',
            $now,
        );
    }

    /**
     * @return list<string>|null
     */
    private function command(bool $locked): ?array
    {
        $args = array_values(array_filter(['audit', $locked ? '--locked' : null, '--format=json', '--no-interaction']));
        $finder = new ExecutableFinder();

        if (null !== $composer = $finder->find('composer')) {
            return [$composer, ...$args];
        }

        $phar = rtrim($this->projectDir, '/').'/composer.phar';

        if (is_file($phar) && null !== $php = $finder->find('php')) {
            return [$php, $phar, ...$args];
        }

        return null;
    }

    /**
     * @param array<string, mixed> $decoded
     *
     * @return list<Advisory>
     */
    private function parseAdvisories(array $decoded): array
    {
        $advisories = [];
        $byPackage = $decoded['advisories'] ?? [];

        if (!\is_array($byPackage)) {
            return [];
        }

        foreach ($byPackage as $packageName => $entries) {
            foreach ((array) $entries as $entry) {
                if (!\is_array($entry)) {
                    continue;
                }

                $advisories[] = new Advisory(
                    packageName: (string) ($entry['packageName'] ?? $packageName),
                    installedVersion: (string) ($entry['affectedVersions'] ?? ''),
                    advisoryId: (string) ($entry['advisoryId'] ?? ($entry['id'] ?? 'unknown')),
                    cve: isset($entry['cve']) && '' !== $entry['cve'] && null !== $entry['cve'] ? (string) $entry['cve'] : null,
                    title: (string) ($entry['title'] ?? 'Security advisory'),
                    affectedVersions: (string) ($entry['affectedVersions'] ?? ''),
                    severity: (string) ($entry['severity'] ?? 'medium'),
                    link: isset($entry['link']) ? (string) $entry['link'] : null,
                    reportedAt: isset($entry['reportedAt']) ? (string) $entry['reportedAt'] : null,
                );
            }
        }

        usort($advisories, static fn (Advisory $a, Advisory $b): int => $b->severityEnum()->rank() <=> $a->severityEnum()->rank());

        return $advisories;
    }
}
