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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

/**
 * One Contao website root (tl_page type "root") with the context needed to
 * distinguish it and its full native CSP state.
 */
final readonly class SiteRoot
{
    public function __construct(
        public int $id,
        public string $title,
        public string $dns,
        public string $language,
        public bool $published,
        public bool $enableCsp,
        public string $csp,
        public bool $cspReportOnly,
        public bool $cspReportLog,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        return new self(
            id: (int) $row['id'],
            title: (string) ($row['title'] ?? ''),
            dns: (string) ($row['dns'] ?? ''),
            language: (string) ($row['language'] ?? ''),
            published: (bool) ($row['published'] ?? false),
            enableCsp: (bool) ($row['enableCsp'] ?? false),
            csp: (string) ($row['csp'] ?? ''),
            cspReportOnly: (bool) ($row['cspReportOnly'] ?? false),
            cspReportLog: (bool) ($row['cspReportLog'] ?? false),
        );
    }

    public function label(): string
    {
        if ('' !== $this->dns && '' !== $this->title) {
            return $this->dns.' — '.$this->title;
        }

        if ('' !== $this->dns) {
            return $this->dns;
        }

        return '' !== $this->title ? $this->title : 'Root '.$this->id;
    }

    public function domainLabel(): string
    {
        return '' !== $this->dns ? $this->dns : '(no domain set)';
    }

    /**
     * @return array{enableCsp: bool, csp: string, cspReportOnly: bool, cspReportLog: bool}
     */
    public function nativeState(): array
    {
        return [
            'enableCsp' => $this->enableCsp,
            'csp' => $this->csp,
            'cspReportOnly' => $this->cspReportOnly,
            'cspReportLog' => $this->cspReportLog,
        ];
    }

    public function modeKey(): string
    {
        if (!$this->enableCsp) {
            return 'off';
        }

        return $this->cspReportOnly ? 'reportOnly' : 'enforce';
    }

    /** A non-empty policy that is more than the Contao default seed. */
    public function hasSubstantivePolicy(): bool
    {
        $normalised = trim(preg_replace('/\s+/', ' ', $this->csp) ?? '');

        return '' !== $normalised && "default-src 'self'" !== $normalised && 'default-src self' !== $normalised;
    }
}
