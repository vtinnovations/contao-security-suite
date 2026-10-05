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

/** Explicit no-op provider: application-only mode remains the safe default. */
final class NullExternalEnforcementProvider implements ExternalEnforcementProviderInterface
{
    public function isConfigured(): bool { return false; }

    public function supportsBlock(): bool { return false; }

    public function supportsUnblock(): bool { return false; }

    public function providerName(): string { return 'none'; }

    public function blockIp(string $ip, ?\DateTimeImmutable $expiresAt, string $reason): ExternalActionResult
    {
        return ExternalActionResult::failed('none', 'block', 'No external enforcement provider is configured.', false);
    }

    public function unblock(string $externalId): ExternalActionResult
    {
        return ExternalActionResult::failed('none', 'unblock', 'No external enforcement provider is configured.', false);
    }

    public function testConnection(): ExternalActionResult
    {
        return ExternalActionResult::failed('none', 'test', 'Application-only enforcement is active.', false);
    }

    public function describeCapabilities(): array { return ['Application-only enforcement']; }
}
