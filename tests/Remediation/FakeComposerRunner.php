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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerRunner;

/**
 * A scripted Composer: records every argument vector and returns the next scripted result; an
 * optional hook can mutate the project (to model composer rewriting composer.lock).
 */
final class FakeComposerRunner extends ComposerRunner
{
    /** @var list<list<string>> */
    public array $calls = [];

    /**
     * @param list<array{exitCode: int, stdout: string, stderr: string, timedOut: bool}> $script
     */
    public function __construct(string $projectDir, private array $script, private readonly bool $available = true, private readonly ?\Closure $onRun = null)
    {
        parent::__construct($projectDir);
    }

    public function isAvailable(): bool
    {
        return $this->available;
    }

    public function run(array $args, int $timeoutSeconds = 600): array
    {
        $this->calls[] = $args;

        if (null !== $this->onRun) {
            ($this->onRun)($args);
        }

        return array_shift($this->script) ?? ['exitCode' => 0, 'stdout' => '', 'stderr' => '', 'timedOut' => false];
    }
}
