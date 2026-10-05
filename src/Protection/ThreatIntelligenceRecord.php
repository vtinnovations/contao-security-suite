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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ThreatIntelligenceRecord
{
    public function __construct(public int $id, public string $ip, public string $provider, public ?int $abuseConfidence, public ?int $asn, public ?string $organisation, public ?string $country, public ?bool $tor, public int $fetchedAt, public int $expiresAt, public string $status, public ?string $lastError)
    {
    }

    /** @param array<string,mixed> $row */
    public static function fromRow(array $row): self
    {
        return new self((int) $row['id'], (string) $row['ip'], (string) $row['provider'], null !== ($row['abuseConfidence'] ?? null) ? (int) $row['abuseConfidence'] : null, null !== ($row['asn'] ?? null) ? (int) $row['asn'] : null, null !== ($row['organisation'] ?? null) ? (string) $row['organisation'] : null, null !== ($row['country'] ?? null) ? (string) $row['country'] : null, null !== ($row['tor'] ?? null) ? (bool) $row['tor'] : null, (int) $row['fetchedAt'], (int) $row['expiresAt'], (string) $row['status'], null !== ($row['lastError'] ?? null) ? (string) $row['lastError'] : null);
    }
}
