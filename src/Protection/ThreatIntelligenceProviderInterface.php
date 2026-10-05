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

interface ThreatIntelligenceProviderInterface
{
    public function isConfigured(): bool;

    public function providerName(): string;

    public function enrich(string $ip): ThreatIntelligenceResult;
}
