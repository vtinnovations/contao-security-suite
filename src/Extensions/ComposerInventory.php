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

/**
 * Reads the installed-package inventory straight from the local Composer
 * metadata — vendor/composer/installed.json for the package list and
 * installed.php for the direct/transitive flag, plus the root composer.json for
 * which requirements are declared directly. No network access, and it never
 * fabricates a "latest available" version.
 */
final class ComposerInventory
{
    /** @var list<PackageRecord>|null */
    private ?array $cache = null;

    public function __construct(
        private readonly string $projectDir,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function isAvailable(): bool
    {
        return is_file($this->projectDir().'/vendor/composer/installed.json');
    }

    /**
     * @return list<PackageRecord>
     */
    public function packages(): array
    {
        if (null !== $this->cache) {
            return $this->cache;
        }

        $installed = $this->readJson('/vendor/composer/installed.json');

        if (null === $installed) {
            return $this->cache = [];
        }

        $rows = $installed['packages'] ?? (array_is_list($installed) ? $installed : []);
        $directNames = $this->directRequirements();
        $devFlags = $this->devRequirementFlags();

        $packages = [];

        foreach ($rows as $row) {
            if (!\is_array($row) || !isset($row['name'])) {
                continue;
            }

            $name = (string) $row['name'];
            $abandoned = $row['abandoned'] ?? false;

            $packages[] = new PackageRecord(
                name: $name,
                version: (string) ($row['version'] ?? $row['version_normalized'] ?? 'unknown'),
                type: (string) ($row['type'] ?? 'library'),
                description: mb_substr((string) ($row['description'] ?? ''), 0, 300),
                homepage: $this->homepage($row),
                direct: isset($directNames[$name]),
                dev: $devFlags[$name] ?? false,
                abandoned: false !== $abandoned,
                replacement: \is_string($abandoned) ? $abandoned : null,
                contaoExtension: $this->isContaoExtension($name, $row),
            );
        }

        usort($packages, static fn (PackageRecord $a, PackageRecord $b): int => strcmp($a->name, $b->name));

        return $this->cache = $packages;
    }

    /**
     * @return list<PackageRecord>
     */
    public function contaoExtensions(): array
    {
        return array_values(array_filter($this->packages(), static fn (PackageRecord $p): bool => $p->contaoExtension));
    }

    /**
     * @return list<PackageRecord>
     */
    public function dependencies(): array
    {
        return array_values(array_filter($this->packages(), static fn (PackageRecord $p): bool => !$p->contaoExtension));
    }

    /**
     * @return list<PackageRecord>
     */
    public function abandoned(): array
    {
        return array_values(array_filter($this->packages(), static fn (PackageRecord $p): bool => $p->abandoned));
    }

    public function contaoCoreVersion(): ?string
    {
        foreach ($this->packages() as $package) {
            if ('contao/core-bundle' === $package->name) {
                return $package->version;
            }
        }

        return null;
    }

    private function projectDir(): string
    {
        return rtrim($this->projectDir, '/');
    }

    /**
     * @param array<string, mixed> $row
     */
    private function homepage(array $row): ?string
    {
        if (\is_string($row['homepage'] ?? null) && '' !== $row['homepage']) {
            return $row['homepage'];
        }

        $source = $row['support']['source'] ?? $row['source']['url'] ?? null;

        return \is_string($source) && '' !== $source ? $source : null;
    }

    /**
     * @param array<string, mixed> $row
     */
    private function isContaoExtension(string $name, array $row): bool
    {
        $type = (string) ($row['type'] ?? '');

        if (\in_array($type, ['contao-bundle', 'contao-module', 'contao-component'], true)) {
            return true;
        }

        if (isset($row['extra']['contao-manager-plugin'])) {
            return true;
        }

        $requires = array_keys((array) ($row['require'] ?? []));

        return \in_array('contao/core-bundle', $requires, true) || str_starts_with($name, 'contao/');
    }

    /**
     * @return array<string, bool>
     */
    private function directRequirements(): array
    {
        $composer = $this->readJson('/composer.json') ?? [];
        $names = [];

        foreach ([...array_keys((array) ($composer['require'] ?? [])), ...array_keys((array) ($composer['require-dev'] ?? []))] as $name) {
            if (\is_string($name) && str_contains($name, '/')) {
                $names[$name] = true;
            }
        }

        return $names;
    }

    /**
     * @return array<string, bool>
     */
    private function devRequirementFlags(): array
    {
        $flags = [];

        try {
            $installed = @include $this->projectDir().'/vendor/composer/installed.php';

            if (\is_array($installed) && isset($installed['versions']) && \is_array($installed['versions'])) {
                foreach ($installed['versions'] as $name => $meta) {
                    $flags[(string) $name] = (bool) ($meta['dev_requirement'] ?? false);
                }
            }
        } catch (\Throwable $e) {
            $this->logger?->info('Security Suite could not read installed.php.', ['message' => $e->getMessage()]);
        }

        return $flags;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readJson(string $relative): ?array
    {
        $path = $this->projectDir().$relative;

        if (!is_file($path) || !is_readable($path)) {
            return null;
        }

        $decoded = json_decode((string) file_get_contents($path), true);

        return \is_array($decoded) ? $decoded : null;
    }
}
