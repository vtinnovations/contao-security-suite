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

use Symfony\Component\HttpFoundation\Request;

interface ChallengeProviderInterface
{
    public function isConfigured(): bool;

    public function providerName(): string;

    public function begin(Request $request, string $purpose): ChallengePresentation;

    public function verify(Request $request, string $purpose): ChallengeVerification;
}
