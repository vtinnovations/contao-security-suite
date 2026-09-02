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
    ) {
    }

    public function build(): SettingsView
    {
        $console = rtrim($this->projectDir, '/').'/bin/console';

        return new SettingsView(
            groups: $this->schema->byGroup(),
            values: $this->settings->all(),
            changeLog: $this->changeLog->recent(20),
            scheduledScansEnabled: $this->settings->scheduledScansEnabled(),
            scanFrequency: $this->settings->scanFrequency(),
            contaoCronCommand: $console.' contao:cron',
            directScanCommand: $console.' security-suite:scan',
            storeAvailable: $this->repository->isAvailable(),
        );
    }
}
