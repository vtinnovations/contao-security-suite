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

use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * The Active Protection decision engine for the Contao backend login (#7, #11,
 * #30–#33). It consumes the existing login-event intelligence — it does NOT
 * build a second counting system: every threshold check is a bounded SUM /
 * DISTINCT-COUNT over the already-recorded, already-aggregated failed-login
 * events.
 *
 * It never touches a tl_user row. Protection acts on the source IP and the
 * IP+username combination only (#6). A username under attack raises severity,
 * it never locks the account (#33).
 *
 * Everything here is Pro-only and fail-safe: if the entitlement check, the
 * settings or the block store are unavailable the gate allows the request and
 * logs internally — a protection fault must never lock out a real administrator.
 */
final class ProtectionGate
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly IpBlockRepository $blocks,
        private readonly IpMatcher $matcher,
        private readonly SecurityEventRepository $events,
        private readonly EntitlementPolicy $entitlement,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?SourceReputationRepository $reputation = null,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?ExternalEnforcementService $external = null,
        private readonly ?ThreatIntelligenceService $intelligence = null,
        private readonly ?Fail2banSignalWriter $signals = null,
        private readonly ?DistributedAttackDetector $distributed = null,
    ) {
    }

    public function config(): ProtectionConfig
    {
        try {
            return $this->settings->protectionConfig();
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite protection config unavailable; protection disabled for this request.', ['message' => $e->getMessage()]);

            return new ProtectionConfig(false, false, false, 4, 900, 20, 10, 6, 900, 3600, 86400, []);
        }
    }

    /** Pro AND "Active backend protection enabled" in Settings (#3, #15). */
    public function isActive(): bool
    {
        try {
            return $this->entitlement->isPro() && $this->config()->enabled;
        } catch (\Throwable) {
            return false;
        }
    }

    public function attackModeActive(): bool
    {
        try {
            return $this->entitlement->isPro() && $this->config()->attackMode;
        } catch (\Throwable) {
            return false;
        }
    }

    public function isTrusted(?string $ip): bool
    {
        if (null === $ip) {
            return false;
        }

        try {
            return $this->matcher->matchesAny($ip, $this->config()->trustedSources);
        } catch (\Throwable) {
            return false;
        }
    }

    /** The single "is the Active Protection family licensed" question for listeners (valid signed Pro only). */
    public function proLicensed(): bool
    {
        return $this->enforcesBlocks();
    }

    /**
     * Whether standing blocks are enforced at all. Enforcement of a block that exists is a Pro
     * capability but is deliberately NOT tied to the "automatic detection" switch: a block an
     * administrator created by hand must hold even while automatic detection is off.
     */
    public function enforcesBlocks(): bool
    {
        try {
            return $this->entitlement->isPro();
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * The effective licence state and whether blocks are enforced, taken from the very entitlement
     * {@see enforcesBlocks()} consults — the administrator diagnostic must not approximate it.
     *
     * @return array{state: string, enforcing: bool, reason: ?string} state is unlicensed|free|pro;
     *                                                                 reason is a safe category code
     */
    public function enforcementStatus(): array
    {
        try {
            $state = $this->entitlement->state();
        } catch (\Throwable) {
            return ['state' => 'unlicensed', 'enforcing' => false, 'reason' => 'unavailable'];
        }

        $label = !$state->valid ? 'unlicensed' : ($state->isPaid() ? 'pro' : 'free');
        $enforcing = $this->enforcesBlocks();

        return [
            'state' => $label,
            'enforcing' => $enforcing,
            'reason' => $enforcing ? null : (!$state->valid ? ($state->reason ?: 'invalid') : 'not_pro'),
        ];
    }

    /**
     * The one canonical standing-block lookup, used for EVERY backend request (login form GET,
     * login POST, password / 2FA / confirm endpoints, the backend itself) — manual and automatic
     * blocks, exact IPv4/IPv6 and CIDR networks alike.
     *
     * Precedence (documented, deterministic): a trusted source bypasses *automatic* blocks; an
     * explicit *manual* block always wins, because it is a deliberate administrator decision (the
     * block action asks for confirmation when the target is trusted).
     */
    public function standingBlockDecision(?string $ip): PreAuthDecision
    {
        try {
            $standing = $this->standingBlockFor($ip);

            if (null === $standing) {
                return PreAuthDecision::allow();
            }

            $this->blocks->registerRejectedHit($standing->id);

            return PreAuthDecision::blockedBy($standing, $this->clock->now()->getTimestamp());
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite standing-block check failed; request allowed.', ['message' => $e->getMessage()]);

            return PreAuthDecision::allow();
        }
    }

    /**
     * The standing block that would reject this source, or null. Read-only: no hit is recorded.
     * {@see standingBlockDecision()} and the Active Protection diagnostic both go through here, so
     * what the administrator is shown is exactly what enforcement decides.
     */
    public function standingBlockFor(?string $ip): ?IpBlockRecord
    {
        if (!$this->enforcesBlocks() || null === $ip) {
            return null;
        }

        $standing = $this->blocks->enforcedBlockFor($ip);

        if (null === $standing || (!$standing->isManual() && $this->isTrusted($ip))) {
            return null;
        }

        return $standing;
    }

    /**
     * Global manual-block enforcement for every main request, frontend and backend alike. Only an
     * explicit administrator block counts here — automatic blocks keep their own scoped handling —
     * and nothing else is consulted: not the automatic-detection switch, Attack Mode, reputation,
     * trust or the visitor's authentication. A rejected request is counted on the block.
     */
    public function manualBlockFor(?string $ip): ?IpBlockRecord
    {
        try {
            $standing = $this->standingBlockFor($ip);

            if (null === $standing || !$standing->isManual()) {
                return null;
            }

            $this->blocks->registerRejectedHit($standing->id);

            return $standing;
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite manual-block check failed; request allowed.', ['message' => $e->getMessage()]);

            return null;
        }
    }

    /**
     * The pre-authentication decision for a backend-login POST (#11): the standing block first,
     * then — only while automatic detection is on — a single bounded count query.
     */
    public function preAuthDecision(?string $ip, ?string $username = null): PreAuthDecision
    {
        try {
            $standingDecision = $this->standingBlockDecision($ip);

            if (!$standingDecision->allowed) {
                return $standingDecision;
            }

            if (!$this->isActive() || null === $ip || $this->isTrusted($ip)) {
                return PreAuthDecision::allow();
            }

            $now = $this->clock->now()->getTimestamp();

            $config = $this->config();
            $targetAttack = $this->distributed?->targetThrottle($ip, $username);
            if (null !== $targetAttack && $targetAttack->isActive()) {
                return PreAuthDecision::rateLimited(300);
            }
            $breach = $this->detectBreach($ip, null, $config);

            if (null === $breach) {
                return PreAuthDecision::allow();
            }

            if ($config->autoBlock) {
                $block = $this->applyAutoBlock($ip, null, $config, $breach);

                return null !== $block
                    ? PreAuthDecision::blockedBy($block, $now)
                    : PreAuthDecision::rateLimited(300);
            }

            // Protection on, automatic blocking off: throttle this request only, no persistent record.
            $this->events->recordProtectionEvent(
                EventType::SourceRateLimited,
                Severity::Warning,
                $ip,
                null,
                'Backend login rate limited by Security Suite',
                ['rule' => $breach['rule'], 'threshold' => $breach['threshold']],
            );

            return PreAuthDecision::rateLimited(300);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite pre-auth protection check failed; request allowed.', ['message' => $e->getMessage()]);

            return PreAuthDecision::allow();
        }
    }

    /**
     * Post-authentication escalation, run after a failed backend login has been
     * recorded (#7). This is what blocks the source on the very attempt that
     * crosses the threshold, so the next request is rejected by the cheap
     * standing-block lookup.
     */
    public function assessAfterFailure(?string $ip, ?string $username): ?IpBlockRecord
    {
        try {
            if (null !== $ip) {
                $this->reputation?->observe($ip, 'backend_failure', ReputationScorer::BACKEND_FAILURE, 'Failed backend login', $username);
            }
            if (!$this->isActive() || null === $ip || $this->isTrusted($ip)) {
                return null;
            }

            $config = $this->config();
            // This is deliberately a temporary target throttle, never an account lock.
            // Per-source rules below remain responsible for ordinary individual attacks.
            $this->distributed?->observeLoginFailure($ip, $username);

            if (!$config->autoBlock) {
                return null;
            }

            $breach = $this->detectBreach($ip, $username, $config);

            return null === $breach ? null : $this->applyAutoBlock($ip, $username, $config, $breach);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite post-failure protection assessment failed.', ['message' => $e->getMessage()]);

            return null;
        }
    }

    public function priorAutoBlockCount(string $ip): int
    {
        try { return $this->blocks->priorAutoBlockCount($ip); } catch (\Throwable) { return 0; }
    }

    public function autoBlockStageTwo(string $ip, string $rule, string $reason, int $attempts, int $prior): ?BlockOutcome
    {
        try {
            if (!$this->isActive() || $this->isTrusted($ip)) { return null; }
            $config = $this->config();
            $block = $this->blocks->autoBlock($ip, $rule, $reason, null, $config->blockSecondsForTier($prior), $attempts, $prior, $config->attackMode);
            if (null !== $block && $block->created) {
                $this->signals?->blocked($ip, $rule, 'application');
                $profile = $this->reputation?->find($ip);
                if (null !== $profile) {
                    $this->intelligence?->schedule($ip);
                    $queued = $this->external?->queueAutomatic($ip, $profile->riskScore, $reason, $this->clock->now()->getTimestamp() + $config->blockSecondsForTier($prior), $config->attackMode);
                    if (null !== $queued) $this->events->recordProtectionEvent(EventType::ExternalBlockQueued, Severity::Info, $ip, null, 'External edge block queued', ['provider' => $queued->provider, 'riskScore' => $profile->riskScore]);
                }
            }
            return $block;
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite Stage 2 automatic block failed.', ['message' => $e->getMessage()]);
            return null;
        }
    }

    // ---- internals -------------------------------------------------------

    /**
     * @return array{rule: string, threshold: int, count: int, severe: bool}|null
     */
    private function detectBreach(string $ip, ?string $username, ProtectionConfig $config): ?array
    {
        $from = $this->clock->now()->modify('-'.$config->windowSeconds.' seconds');

        $distinctUsers = $this->events->distinctUsernamesFromIp($ip, $from);

        // Password spraying is the strongest signal (#30).
        if ($distinctUsers >= $config->effectiveSprayThreshold()) {
            return ['rule' => IpBlockRecord::RULE_PASSWORD_SPRAY, 'threshold' => $config->effectiveSprayThreshold(), 'count' => $distinctUsers, 'severe' => true];
        }

        $ipFails = $this->events->countFailedLogins(null, $ip, $from);

        // Source-IP flood works even when the attacker cycles usernames (#32).
        if ($ipFails >= $config->effectiveIpThreshold()) {
            return ['rule' => IpBlockRecord::RULE_SOURCE_IP, 'threshold' => $config->effectiveIpThreshold(), 'count' => $ipFails, 'severe' => false];
        }

        // Brute force: same IP + same username (#31).
        if (null !== $username && '' !== $username) {
            $ipUserFails = $this->events->countFailedLogins($username, $ip, $from);

            if ($ipUserFails >= $config->effectiveIpUsernameThreshold()) {
                return ['rule' => IpBlockRecord::RULE_IP_USERNAME, 'threshold' => $config->effectiveIpUsernameThreshold(), 'count' => $ipUserFails, 'severe' => false];
            }
        }

        return null;
    }

    /**
     * @param array{rule: string, threshold: int, count: int, severe: bool} $breach
     */
    private function applyAutoBlock(string $ip, ?string $username, ProtectionConfig $config, array $breach): ?IpBlockRecord
    {
        $prior = $this->blocks->priorAutoBlockCount($ip);
        $duration = $config->blockSecondsForTier($prior);
        $reason = $this->reasonFor($breach['rule'], $breach['count']);

        $outcome = $this->blocks->autoBlock(
            $ip,
            $breach['rule'],
            $reason,
            IpBlockRecord::RULE_IP_USERNAME === $breach['rule'] ? $username : null,
            $duration,
            $breach['count'],
            $prior,
            $config->attackMode,
        );

        if (null === $outcome) {
            return null;
        }

        if ($outcome->created) {
            $isSpray = IpBlockRecord::RULE_PASSWORD_SPRAY === $breach['rule'];
            $this->signals?->blocked($ip, $breach['rule'], 'application');

            $profile = $this->reputation?->observe($ip, 'automatic_block', ReputationScorer::AUTOMATIC_BLOCK, $reason, $username);
            if (null !== $profile) {
                $this->intelligence?->schedule($ip);
                $queued = $this->external?->queueAutomatic($ip, $profile->riskScore, $reason, $this->clock->now()->getTimestamp() + $duration, $config->attackMode);
                if (null !== $queued) $this->events->recordProtectionEvent(EventType::ExternalBlockQueued, Severity::Info, $ip, $username, 'External edge block queued', ['provider' => $queued->provider, 'riskScore' => $profile->riskScore]);
            }
            if (null !== $profile && $profile->riskScore >= 40) {
                $this->events->recordProtectionEvent(EventType::SourceReputationEscalated, Severity::High, $ip, $username, 'Source reputation escalated by automatic block', ['rule' => $breach['rule'], 'riskScore' => $profile->riskScore]);
            }
            if (null !== $profile && (new ReputationScorer())->repeatOffender($profile)) {
                $this->events->recordProtectionEvent(EventType::RepeatOffenderDetected, Severity::High, $ip, $username, 'Repeat offender detected by Active Protection', ['rule' => $breach['rule'], 'riskScore' => $profile->riskScore]);
                $this->notifications?->notify(EventType::RepeatOffenderDetected, $ip, 'Repeat offender escalated', 'A source with repeated hostile history reached the repeat-offender threshold. Review Active Protection.');
            }

            $this->events->recordEvent(
                $isSpray ? EventType::PasswordSprayBlocked : EventType::SourceAutoBlocked,
                $isSpray || $config->attackMode ? Severity::High : Severity::Warning,
                'success',
                'active_protection',
                $isSpray
                    ? 'Password-spraying source blocked by Security Suite'
                    : 'Backend login source automatically blocked by Security Suite',
                array_filter([
                    'ip' => $ip,
                    'rule' => $breach['rule'],
                    'attempts' => $breach['count'],
                    'blockMinutes' => (int) round($duration / 60),
                    'tier' => min($prior, 2),
                    'attackMode' => $config->attackMode ? '1' : '0',
                ], static fn ($v): bool => null !== $v && '' !== $v),
                );
                $this->notifications?->notify($isSpray ? EventType::PasswordSprayBlocked : EventType::SourceAutoBlocked, $ip, $isSpray ? 'Password spraying blocked' : 'Automatic source block', $reason);
            }

        return $outcome->record;
    }

    private function reasonFor(string $rule, int $count): string
    {
        return match ($rule) {
            IpBlockRecord::RULE_PASSWORD_SPRAY => \sprintf('Password spraying: failed backend logins against %d distinct usernames from this source', $count),
            IpBlockRecord::RULE_SOURCE_IP => \sprintf('%d failed backend logins from this source in the protection window', $count),
            IpBlockRecord::RULE_IP_USERNAME => \sprintf('%d failed backend logins from this source against one username', $count),
            default => 'Automatically blocked by Security Suite active protection',
        };
    }
}
