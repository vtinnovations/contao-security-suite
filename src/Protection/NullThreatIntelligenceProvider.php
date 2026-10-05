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

final class NullThreatIntelligenceProvider implements ThreatIntelligenceProviderInterface
{
    public function isConfigured(): bool { return false; }

    public function providerName(): string { return 'none'; }

    public function enrich(string $ip): ThreatIntelligenceResult
    {
        return new ThreatIntelligenceResult(false, 'none', message: 'No threat-intelligence provider is configured.');
    }
}
