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

use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * Runs one constrained Composer command in the project directory and returns its exit code and
 * (bounded) output. It never builds a command from request data — callers pass a fixed argument
 * vector — and it never runs through a shell.
 *
 * Every run is non-interactive, has a hard timeout and always carries the flags the remediation
 * relies on (`--no-interaction`, `--no-progress`); the handlers add `--no-scripts --no-plugins`
 * so no package script or Composer plugin executes inside a web request.
 */
class ComposerRunner
{
    private const OUTPUT_LIMIT = 20000;

    public function __construct(private readonly string $projectDir)
    {
    }

    public function isAvailable(): bool
    {
        return null !== $this->binary();
    }

    /**
     * @param list<string> $args Composer arguments (without the binary), e.g. ['update', 'vendor/pkg', '--dry-run']
     *
     * @return array{exitCode: int, stdout: string, stderr: string, timedOut: bool}
     */
    public function run(array $args, int $timeoutSeconds = 600): array
    {
        $binary = $this->binary();

        if (null === $binary) {
            return ['exitCode' => 127, 'stdout' => '', 'stderr' => 'composer not found', 'timedOut' => false];
        }

        $env = [
            'COMPOSER_NO_INTERACTION' => '1',
            'COMPOSER_DISABLE_XDEBUG_WARN' => '1',
            'COMPOSER_ALLOW_SUPERUSER' => '0',
        ];

        if (false === getenv('HOME') && false === getenv('COMPOSER_HOME')) {
            $home = rtrim($this->projectDir, '/').'/var/contao_security_suite/composer-home';
            @mkdir($home, 0775, true);
            $env['COMPOSER_HOME'] = $home;
        }

        $process = new Process([...$binary, ...$args, '--no-interaction', '--no-progress'], $this->projectDir, $env);
        $process->setTimeout($timeoutSeconds);

        try {
            $process->run();
        } catch (\Symfony\Component\Process\Exception\ProcessTimedOutException) {
            return ['exitCode' => 124, 'stdout' => '', 'stderr' => 'timed out', 'timedOut' => true];
        } catch (\Throwable $e) {
            return ['exitCode' => 1, 'stdout' => '', 'stderr' => mb_substr($e->getMessage(), 0, 300), 'timedOut' => false];
        }

        return [
            'exitCode' => (int) $process->getExitCode(),
            'stdout' => mb_substr($process->getOutput(), 0, self::OUTPUT_LIMIT),
            'stderr' => mb_substr($process->getErrorOutput(), 0, self::OUTPUT_LIMIT),
            'timedOut' => false,
        ];
    }

    /**
     * @return list<string>|null
     */
    private function binary(): ?array
    {
        $finder = new ExecutableFinder();

        if (null !== $composer = $finder->find('composer')) {
            return [$composer];
        }

        $phar = rtrim($this->projectDir, '/').'/composer.phar';

        if (is_file($phar) && null !== $php = $finder->find('php')) {
            return [$php, $phar];
        }

        return null;
    }
}
