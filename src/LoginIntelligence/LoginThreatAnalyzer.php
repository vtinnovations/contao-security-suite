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

namespace Vtinnovations\ContaoSecuritySuite\LoginIntelligence;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\LoginThreatKind;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;

/**
 * Deterministic, rule-based analysis of recent failed backend logins. No
 * machine learning, no external services — just thresholds (all in
 * {@see DetectionThresholds}) over the persisted event aggregates.
 *
 *  - {@see self::analyse()}    returns the single most significant cluster, for
 *                              the dashboard's "Suspicious Login Activity" card.
 *  - {@see self::analyseAll()} returns every cluster above threshold, for the
 *                              Login Security screen.
 *
 * Rules (deterministic):
 *  - many failures against one username, ≤ few source IPs   -> Possible brute-force
 *  - many failures against one username, several source IPs -> Possible distributed credential-stuffing
 *  - one source IP against many distinct usernames          -> Possible password-spraying
 *
 * Severity escalates when the targeted username is a real account, and further
 * when it is a real administrator. Nothing here claims a credential was
 * compromised.
 */
final class LoginThreatAnalyzer
{
    /** @deprecated kept for BC; use DetectionThresholds::$windowDays */
    public const WINDOW_DAYS = 3;

    private readonly DetectionThresholds $thresholds;

    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly BackendUserLookup $userLookup,
        private readonly Clock $clock,
        ?DetectionThresholds $thresholds = null,
    ) {
        $this->thresholds = $thresholds ?? new DetectionThresholds();
    }

    public function analyse(): ?LoginThreat
    {
        return $this->analyseAll()[0] ?? null;
    }

    /**
     * @return list<LoginThreat> most significant first
     */
    public function analyseAll(): array
    {
        $since = $this->thresholds->windowStart($this->clock->now());

        $threats = [
            ...$this->usernameClusters($since),
            ...$this->ipClusters($since),
        ];

        usort($threats, static fn (LoginThreat $a, LoginThreat $b): int => $b->severity->rank() <=> $a->severity->rank() ?: $b->attempts <=> $a->attempts);

        return array_values($threats);
    }

    /**
     * @return list<LoginThreat>
     */
    private function usernameClusters(\DateTimeImmutable $since): array
    {
        $out = [];

        foreach ($this->events->usernameFailureClusters($since, $this->thresholds->minAttemptsPerUsername) as $cluster) {
            $info = $this->userLookup->resolve($cluster['username']);
            $distributed = $cluster['distinctIps'] >= $this->thresholds->distributedIpThreshold;

            $out[] = new LoginThreat(
                kind: $distributed ? LoginThreatKind::CredentialStuffing : LoginThreatKind::BruteForce,
                severity: $this->severityFor($info->isAdmin, $info->exists, $cluster['attempts']),
                attempts: $cluster['attempts'],
                distinctIps: $cluster['distinctIps'],
                distinctUsernames: 1,
                windowDays: $this->thresholds->windowDays,
                lastSeen: (new \DateTimeImmutable())->setTimestamp($cluster['lastSeen']),
                username: $cluster['username'],
                ip: null,
                targetExists: $info->exists,
                targetIsAdmin: $info->isAdmin,
            );
        }

        return $out;
    }

    /**
     * @return list<LoginThreat>
     */
    private function ipClusters(\DateTimeImmutable $since): array
    {
        $out = [];

        foreach ($this->events->ipFailureClusters($since, $this->thresholds->minUsernamesForSpraying) as $cluster) {
            $out[] = new LoginThreat(
                kind: LoginThreatKind::PasswordSpraying,
                severity: $cluster['attempts'] >= 100 ? Severity::High : Severity::Medium,
                attempts: $cluster['attempts'],
                distinctIps: 1,
                distinctUsernames: $cluster['distinctUsernames'],
                windowDays: $this->thresholds->windowDays,
                lastSeen: (new \DateTimeImmutable())->setTimestamp($cluster['lastSeen']),
                username: null,
                ip: $cluster['ip'],
            );
        }

        return $out;
    }

    private function severityFor(bool $isAdmin, bool $exists, int $attempts): Severity
    {
        if ($isAdmin) {
            return $attempts >= 25 ? Severity::Critical : Severity::High;
        }

        if ($exists) {
            return $attempts >= 50 ? Severity::High : Severity::Medium;
        }

        return $attempts >= 100 ? Severity::Medium : Severity::Low;
    }
}
