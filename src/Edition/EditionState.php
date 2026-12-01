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

namespace Vtinnovations\ContaoSecuritySuite\Edition;

/**
 * The outcome of judging the stored record, entirely offline, against this installation's trusted
 * domain inventory.
 *
 * Immutable on purpose: it is shared input for every feature boundary, never a switch any of them
 * can flip. `reason` is a machine code for messaging and safe operational logging — never shown raw.
 */
final readonly class EditionState
{
    public const OK = 'ok';

    /** This build holds no usable verification anchor, so nothing can be judged at all. */
    public const NO_ANCHORS = 'signing_key_store_empty';

    /** Nothing stored yet. */
    public const MISSING = 'missing';

    /** Unparseable, wrong schema, or structurally out of contract. */
    public const MALFORMED = 'malformed';

    public const BAD_SIGNATURE = 'bad_signature';
    public const WRONG_PRODUCT = 'wrong_product';

    /**
     * Authentic and authoritative, but a negative entitlement: the vendor has withdrawn this
     * installation's paid entitlement. It is a successful state transition, not a verification
     * failure — {@see EditionState::$authentic} is true.
     */
    public const REVOKED = 'revoked';

    /**
     * Authentic, but the signed online-refresh lease has run out: this installation is past both
     * `license_refresh_required_at` and `license_grace_until` and has not re-verified since. Paid
     * capability fails closed until a newer signed state is fetched.
     */
    public const LEASE_EXPIRED = 'lease_expired';

    /** Authentic, but issued before the multi-domain fields existed: an update is required. */
    public const REFRESH_REQUIRED = 'refresh_required';

    /** This installation has no configured domain a record could be matched against. */
    public const NO_CONFIGURED_DOMAIN = 'no_configured_domain';

    /** Authentic, but none of its bound hosts is configured here. */
    public const DOMAIN_MISMATCH = 'domain_mismatch';

    public const NOT_STARTED = 'not_started';
    public const EXPIRED     = 'expired';

    /**
     * @param list<string> $features
     * @param list<string> $boundDomains the signed exact-host set, in the order it was signed
     */
    private function __construct(
        public bool $valid,
        public string $reason,
        public string $tier = '',
        public string $package = '',
        public array $features = [],
        public ?int $expiresAt = null,
        public ?int $startsAt = null,
        public int $version = 0,
        public string $matchedDomain = '',
        public array $boundDomains = [],
        public int $maxDomains = 0,
        public bool $lifetime = false,
        public bool $freeAvailable = false,
        public bool $expiredFallback = false,
        public bool $authentic = false,
        public bool $demo = false,
    ) {
    }

    /**
     * The contract carries no tier field — only the package code — so the free/paid split is derived
     * here, in one place, rather than at each call site.
     *
     * `$expiredFallback` marks the one exception: a Pro record whose term has passed but whose
     * signed `free_available` authorises the documented Free feature set to stay unlocked. The
     * original `$package` ("pro") is kept for display so an administrator can see what lapsed, while
     * the tier is forced to `free` so paid capabilities stay locked.
     *
     * `$demo` is display-only: it mirrors the signed `license_is_demo` flag (a time-limited Pro) so
     * the licence section can label it. No gating, entitlement or feature limit reads it.
     *
     * @param list<string> $features
     * @param list<string> $boundDomains
     */
    public static function granted(
        string $package,
        array $features,
        ?int $expiresAt,
        ?int $startsAt,
        int $version,
        string $matchedDomain,
        array $boundDomains,
        int $maxDomains,
        bool $lifetime,
        bool $freeAvailable,
        bool $expiredFallback = false,
        bool $demo = false,
    ): self {
        return new self(
            true,
            self::OK,
            $expiredFallback || 'free' === $package ? 'free' : 'paid',
            $package,
            $features,
            $expiresAt,
            $startsAt,
            $version,
            $matchedDomain,
            $boundDomains,
            $maxDomains,
            $lifetime,
            $freeAvailable,
            $expiredFallback,
            true,
            $demo,
        );
    }

    /**
     * Withheld. `version` is carried through when the record was authentic but not usable here, so
     * rollback protection still has a floor to compare against.
     */
    public static function withheld(string $reason, int $version = 0): self
    {
        return new self(false, $reason, version: $version);
    }

    /**
     * An authentic negative authoritative state: the signed record verified, but it says this
     * installation is no longer entitled (a revocation, a lapsed lease, an expiry with no signed
     * Free fallback). It is not a verification failure — {@see self::$authentic} is true and the
     * caller must persist it as a state transition, not discard it.
     */
    public static function negative(string $reason, int $version, string $targetDomain = ''): self
    {
        return new self(false, $reason, version: $version, matchedDomain: $targetDomain, authentic: true);
    }

    public function isFree(): bool
    {
        return 'free' === $this->tier;
    }

    public function isPaid(): bool
    {
        return 'paid' === $this->tier;
    }

    public function hasFeature(string $feature): bool
    {
        return \in_array($feature, $this->features, true);
    }
}
