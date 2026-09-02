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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One security advisory affecting an installed package, as reported by
 * `composer audit` (which sources the Packagist / FriendsOfPHP / GitHub
 * advisory database). Not scraped — it is authoritative Composer data.
 */
final readonly class Advisory
{
    public function __construct(
        public string $packageName,
        public string $installedVersion,
        public string $advisoryId,
        public ?string $cve,
        public string $title,
        public string $affectedVersions,
        public string $severity,
        public ?string $link,
        public ?string $reportedAt,
    ) {
    }

    public function severityEnum(): Severity
    {
        return match (strtolower($this->severity)) {
            'critical' => Severity::Critical,
            'high' => Severity::High,
            'medium' => Severity::Medium,
            'low' => Severity::Low,
            default => Severity::Medium,
        };
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'packageName' => $this->packageName, 'installedVersion' => $this->installedVersion,
            'advisoryId' => $this->advisoryId, 'cve' => $this->cve, 'title' => $this->title,
            'affectedVersions' => $this->affectedVersions, 'severity' => $this->severity,
            'link' => $this->link, 'reportedAt' => $this->reportedAt,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            packageName: (string) ($data['packageName'] ?? ''),
            installedVersion: (string) ($data['installedVersion'] ?? ''),
            advisoryId: (string) ($data['advisoryId'] ?? ''),
            cve: isset($data['cve']) && '' !== $data['cve'] ? (string) $data['cve'] : null,
            title: (string) ($data['title'] ?? ''),
            affectedVersions: (string) ($data['affectedVersions'] ?? ''),
            severity: (string) ($data['severity'] ?? 'medium'),
            link: isset($data['link']) ? (string) $data['link'] : null,
            reportedAt: isset($data['reportedAt']) ? (string) $data['reportedAt'] : null,
        );
    }
}
