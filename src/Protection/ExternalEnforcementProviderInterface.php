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

interface ExternalEnforcementProviderInterface
{
    public function isConfigured(): bool;

    public function supportsBlock(): bool;

    public function supportsUnblock(): bool;

    public function providerName(): string;

    public function blockIp(string $ip, ?\DateTimeImmutable $expiresAt, string $reason): ExternalActionResult;

    public function unblock(string $externalId): ExternalActionResult;

    public function testConnection(): ExternalActionResult;

    /** @return list<string> */
    public function describeCapabilities(): array;
}
