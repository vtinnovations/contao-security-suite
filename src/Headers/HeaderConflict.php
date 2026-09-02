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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One detected conflict or contradiction between the headers the Security Suite
 * / Contao is configured to send and the headers actually observed on the live
 * response (which may also come from Apache/nginx/Plesk, a proxy, a CDN or
 * another extension).
 */
final readonly class HeaderConflict
{
    public function __construct(
        public string $code,
        public Severity $severity,
        public string $headerName,
        public string $detail,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return ['code' => $this->code, 'severity' => $this->severity->value, 'headerName' => $this->headerName, 'detail' => $this->detail];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['code'] ?? ''),
            Severity::tryFrom((string) ($data['severity'] ?? 'medium')) ?? Severity::Medium,
            (string) ($data['headerName'] ?? ''),
            (string) ($data['detail'] ?? ''),
        );
    }
}
