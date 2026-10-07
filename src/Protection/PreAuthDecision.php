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

/**
 * The outcome of the pre-authentication protection check for one backend-login
 * request (#11): allow it through to Contao's authenticator, or reject it now
 * with an HTTP 429 and a Retry-After.
 *
 * The rejection carries no information about the target (#12).
 */
final readonly class PreAuthDecision
{
    private function __construct(
        public bool $allowed,
        public int $retryAfter,
        public ?int $blockId,
        public bool $blocked,
        public bool $manual,
    ) {
    }

    public static function allow(): self
    {
        return new self(true, 0, null, false, false);
    }

    /** A standing block is in force — reject cheaply and register the hit. */
    public static function blockedBy(IpBlockRecord $block, int $now): self
    {
        return new self(false, max(1, $block->remainingSeconds($now) ?: 900), $block->id, true, $block->isManual());
    }

    /** A soft rate limit (protection on, automatic blocking off): reject only this request. */
    public static function rateLimited(int $retryAfter): self
    {
        return new self(false, max(1, $retryAfter), null, false, false);
    }
}
