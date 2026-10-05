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
 * Everything the Settings screen renders: the grouped setting definitions, the
 * current values, the security-relevant change history and the honest
 * scheduled-scan status (the exact command hosting must run — never a bare
 * "scheduled scans active" claim).
 */
final readonly class SettingsView
{
    /**
     * @param array<string, list<SettingDefinition>>                                                                  $groups
     * @param array<string, mixed>                                                                                    $values
     * @param list<array{key: string, category: string, oldValue: ?string, newValue: ?string, actor: string, changedAt: \DateTimeImmutable}> $changeLog
     */
    public function __construct(
        public array $groups,
        public array $values,
        public array $changeLog,
        public bool $scheduledScansEnabled,
        public string $scanFrequency,
        public string $contaoCronCommand,
        public string $directScanCommand,
        public bool $storeAvailable,
        public string $apacheHardeningSnippet = '',
        public string $nginxHardeningSnippet = '',
        public string $hardeningLimitation = '',
    ) {
    }

    public function value(string $key): mixed
    {
        return $this->values[$key] ?? null;
    }

    /**
     * @return list<string>
     */
    public function pathLines(string $key): array
    {
        $value = $this->values[$key] ?? [];

        return \is_array($value) ? array_values(array_map('strval', $value)) : [];
    }
}
