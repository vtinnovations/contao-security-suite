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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * The result of verifying that a fix really changed the underlying condition.
 *
 *  - verified  the effective state was re-checked and the condition is gone;
 *  - pending   the change was written and read back correctly, but the running
 *              process cannot show its effect yet (a `.user.ini` cache window,
 *              an env file read at boot). The finding is NOT resolved — it moves
 *              to "remediation pending" and the next scan resolves it once the
 *              check observes the new state;
 *  - failed    the condition is still present or the written state is wrong.
 */
final readonly class RemediationVerification
{
    public const VERIFIED = 'verified';
    public const PENDING = 'pending';
    public const FAILED = 'failed';

    private function __construct(public string $state, public ?string $reason = null)
    {
    }

    public static function verified(): self
    {
        return new self(self::VERIFIED);
    }

    public static function pending(?string $reason = null): self
    {
        return new self(self::PENDING, $reason);
    }

    public static function failed(string $reason): self
    {
        return new self(self::FAILED, $reason);
    }

    public function isVerified(): bool
    {
        return self::VERIFIED === $this->state;
    }

    public function isPending(): bool
    {
        return self::PENDING === $this->state;
    }
}
