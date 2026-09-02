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

/**
 * The outcome of a Composer dependency audit.
 *
 *  - COMPLETED: `composer audit` ran and returned valid data. `advisories` may
 *    be empty — that genuinely means "no known vulnerabilities".
 *  - UNAVAILABLE: the audit could not run (no Composer binary, offline, timeout).
 *    This is NEVER shown as healthy — the check reports it as "could not run".
 *  - FAILED: the audit ran but its output could not be understood.
 */
final readonly class AuditReport
{
    public const COMPLETED = 'completed';
    public const UNAVAILABLE = 'unavailable';
    public const FAILED = 'failed';
    /** Dependency advisory checking is switched off in the Settings module. */
    public const DISABLED = 'disabled';

    /**
     * @param list<Advisory> $advisories
     */
    public function __construct(
        public string $status,
        public array $advisories,
        public string $message,
        public int $ranAt,
    ) {
    }

    public static function unavailable(string $message, int $ranAt): self
    {
        return new self(self::UNAVAILABLE, [], $message, $ranAt);
    }

    public static function disabled(int $ranAt): self
    {
        return new self(self::DISABLED, [], 'Dependency advisory checking is disabled in the Security Suite settings.', $ranAt);
    }

    public function ran(): bool
    {
        return self::COMPLETED === $this->status;
    }

    public function hasVulnerabilities(): bool
    {
        return self::COMPLETED === $this->status && [] !== $this->advisories;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'status' => $this->status,
            'advisories' => array_map(static fn (Advisory $a): array => $a->toArray(), $this->advisories),
            'message' => $this->message,
            'ranAt' => $this->ranAt,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            status: (string) ($data['status'] ?? self::UNAVAILABLE),
            advisories: array_map([Advisory::class, 'fromArray'], (array) ($data['advisories'] ?? [])),
            message: (string) ($data['message'] ?? ''),
            ranAt: (int) ($data['ranAt'] ?? 0),
        );
    }
}
