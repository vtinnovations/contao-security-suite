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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

use Vtinnovations\ContaoSecuritySuite\Protection\SensitivePathHardeningService;

/**
 * Read-only view-model builder for the Settings screen.
 */
final class SettingsOverview
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly SettingSchema $schema,
        private readonly SettingsChangeLog $changeLog,
        private readonly SettingsRepository $repository,
        private readonly string $projectDir,
        private readonly ?SensitivePathHardeningService $hardening = null,
    ) {
    }

    public function build(): SettingsView
    {
        $console = rtrim($this->projectDir, '/').'/bin/console';

        return new SettingsView(
            groups: $this->schema->byGroup(),
            // Secret settings are intentionally reduced to a configured flag at
            // the presentation boundary. Runtime services read the decrypted
            // value directly from SecuritySuiteSettings; Twig never receives it.
            values: $this->displayValues(),
            changeLog: $this->changeLog->recent(20),
            scheduledScansEnabled: $this->settings->scheduledScansEnabled(),
            scanFrequency: $this->settings->scanFrequency(),
            contaoCronCommand: $console.' contao:cron',
            directScanCommand: $console.' security-suite:scan',
            storeAvailable: $this->repository->isAvailable(),
            apacheHardeningSnippet: $this->settings->serverGuidanceEnabled() ? ($this->hardening?->apacheSnippet() ?? '') : '',
            nginxHardeningSnippet: $this->settings->serverGuidanceEnabled() ? ($this->hardening?->nginxSnippet() ?? '') : '',
            hardeningLimitation: $this->settings->serverGuidanceEnabled() ? ($this->hardening?->limitation() ?? '') : '',
        );
    }

    /** @return array<string, mixed> */
    private function displayValues(): array
    {
        $values = $this->settings->all();

        foreach ($this->schema->definitions() as $definition) {
            if (SettingType::Secret !== $definition->type) {
                continue;
            }

            $values[$definition->key] = '' !== (string) ($values[$definition->key] ?? '');
        }

        return $values;
    }
}
