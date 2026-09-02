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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatNarrator;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserDirectory;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserProfile;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;

/**
 * Composes the whole Login Security screen from real recorded backend login
 * events and current tl_user data. Every figure is computed from actual
 * activity; there is no fabricated attack information anywhere.
 */
final class LoginSecurityOverview
{
    private const TOP_LIMIT = 12;

    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly LoginThreatAnalyzer $analyzer,
        private readonly LoginThreatNarrator $narrator,
        private readonly LoginSuccessAnalyzer $successAnalyzer,
        private readonly LoginTrendService $trends,
        private readonly BackendUserStats $userStats,
        private readonly BackendUserDirectory $userDirectory,
        private readonly BackendUserLookup $userLookup,
        private readonly Clock $clock,
    ) {
    }

    public function build(): LoginSecurityView
    {
        $now = $this->clock->now();
        $since30d = $now->modify('-30 days');

        $usernameRows = $this->events->usernameAttackRows($since30d);
        $ipRows = $this->events->ipAttackRows($since30d);
        $successIps = array_flip($this->events->successfulLoginIpsSince($since30d));

        $targetedAccounts = $this->targetedAccounts($usernameRows);
        $snapshot = $this->userStats->snapshot();
        $clusters = $this->analyzer->analyseAll();
        $recentSuccesses = $this->successAnalyzer->recentSuccesses();

        return new LoginSecurityView(
            failed24h: $this->events->countFailedLoginsSince($now->modify('-24 hours')),
            failed3d: $this->events->countFailedLoginsSince($now->modify('-3 days')),
            failed7d: $this->events->countFailedLoginsSince($now->modify('-7 days')),
            failed30d: $this->events->countFailedLoginsSince($since30d),
            successful7d: $this->events->countSuccessfulLoginsSince($now->modify('-7 days')),
            successful30d: $this->events->countSuccessfulLoginsSince($since30d),
            uniqueAttackingIps: \count($ipRows),
            usernamesTargeted: \count($usernameRows),
            validUsersTargeted: \count(array_filter($targetedAccounts, static fn (TargetedAccount $a): bool => $a->exists())),
            adminUsernamesTargeted: \count(array_filter($targetedAccounts, static fn (TargetedAccount $a): bool => $a->isAdministrator())),
            clusters: $clusters,
            clusterAssessments: array_map($this->narrator->assessment(...), $clusters),
            targetedAccounts: $targetedAccounts,
            sources: $this->sources($ipRows, $successIps),
            trends: $this->trends->all(),
            recentSuccesses: $recentSuccesses,
            suspiciousSuccesses: $this->successAnalyzer->suspiciousSuccesses($recentSuccesses),
            userSnapshot: $snapshot,
            accountConcerns: $this->accountConcerns($now),
            protection: new LoginProtectionStatus(
                suiteEnforcing: false,
                contaoThrottlingKey: 'none',
                ipBlockingKey: 'not_configured',
                twoFactorEnforced: $snapshot->enforceBackendTwoFactor,
            ),
            monitoringSince: $this->events->earliestEventTime(),
            generatedAt: $now,
        );
    }

    /**
     * @param list<array{username: string, attempts: int, distinctIps: int, userId: int|null, targetExists: bool, targetIsAdmin: bool, firstSeen: int, lastSeen: int}> $rows
     *
     * @return list<TargetedAccount>
     */
    private function targetedAccounts(array $rows): array
    {
        $out = [];

        foreach (\array_slice($rows, 0, self::TOP_LIMIT) as $row) {
            // Re-resolve against current tl_user so "valid administrator"
            // reflects reality now, not only what was true at attack time.
            $info = $this->userLookup->resolve($row['username']);

            $out[] = new TargetedAccount(
                username: $row['username'],
                attempts: $row['attempts'],
                distinctIps: $row['distinctIps'],
                classification: $info->classification(),
                firstSeen: (new \DateTimeImmutable())->setTimestamp($row['firstSeen']),
                lastSeen: (new \DateTimeImmutable())->setTimestamp($row['lastSeen']),
            );
        }

        return $out;
    }

    /**
     * @param list<array{ip: string, attempts: int, distinctUsernames: int, firstSeen: int, lastSeen: int}> $rows
     * @param array<string, int>                                                                            $successIps
     *
     * @return list<SourceAddress>
     */
    private function sources(array $rows, array $successIps): array
    {
        $out = [];

        foreach (\array_slice($rows, 0, self::TOP_LIMIT) as $row) {
            $out[] = new SourceAddress(
                ip: $row['ip'],
                attempts: $row['attempts'],
                distinctUsernames: $row['distinctUsernames'],
                firstSeen: (new \DateTimeImmutable())->setTimestamp($row['firstSeen']),
                lastSeen: (new \DateTimeImmutable())->setTimestamp($row['lastSeen']),
                succeededAfterFailures: isset($successIps[$row['ip']]),
                severity: $this->sourceSeverity($row['attempts'], $row['distinctUsernames'], isset($successIps[$row['ip']])),
            );
        }

        return $out;
    }

    private function sourceSeverity(int $attempts, int $distinctUsernames, bool $succeeded): Severity
    {
        if ($succeeded && $attempts >= 20) {
            return Severity::High;
        }

        return match (true) {
            $attempts >= 100 || $distinctUsernames >= 8 => Severity::High,
            $attempts >= 25 || $distinctUsernames >= 4 => Severity::Warning,
            default => Severity::Low,
        };
    }

    /**
     * @return list<LoginAccountConcern>
     */
    private function accountConcerns(\DateTimeImmutable $now): array
    {
        $dormantCutoff = $now->modify('-90 days');
        $concerns = [];

        foreach ($this->userDirectory->profiles() as $profile) {
            $concern = $this->concernFor($profile, $dormantCutoff);

            if (null !== $concern) {
                $concerns[] = $concern;
            }
        }

        usort($concerns, static fn (LoginAccountConcern $a, LoginAccountConcern $b): int => $b->severity->rank() <=> $a->severity->rank());

        return \array_slice($concerns, 0, 15);
    }

    private function concernFor(BackendUserProfile $profile, \DateTimeImmutable $dormantCutoff): ?LoginAccountConcern
    {
        if ($profile->isDisabled) {
            return new LoginAccountConcern($profile->username, 'disabled', Severity::Info, $profile->isAdmin, $profile->lastLogin);
        }

        if ($profile->isActive && !$profile->hasTwoFactor && $profile->isAdmin) {
            return new LoginAccountConcern($profile->username, 'admin_no_2fa', Severity::High, true, $profile->lastLogin);
        }

        if ($profile->isActive && $profile->isAdmin && $profile->dormantSince($dormantCutoff)) {
            return new LoginAccountConcern($profile->username, 'dormant_admin', Severity::Medium, true, $profile->lastLogin);
        }

        if ($profile->isActive && !$profile->hasTwoFactor) {
            return new LoginAccountConcern($profile->username, 'user_no_2fa', Severity::Medium, false, $profile->lastLogin);
        }

        return null;
    }
}
