<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/** Deterministic cross-source correlation for short-lived hostile campaigns. */
final class DistributedAttackDetector
{
    private const ROUTE_MAX = 96;

    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly DistributedAttackRepository $repository,
        private readonly SecurityEventRepository $events,
        private readonly EntitlementPolicy $entitlement,
        private readonly Clock $clock,
        private readonly string $secret,
        private readonly ?SourceReputationRepository $reputation = null,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function observeLoginFailure(?string $ip, ?string $username, bool $trusted = false): ?DistributedAttackAssessment
    {
        $account = null !== $username && '' !== trim($username) ? $this->accountKey($username) : null;

        return $this->observe($ip, 'backend_login', $account, $trusted);
    }

    public function observeRoute(?string $ip, string $routeFamily, bool $trusted = false): ?DistributedAttackAssessment
    {
        return $this->observe($ip, $this->routeFamily($routeFamily), null, $trusted);
    }

    public function observe(?string $ip, ?string $routeFamily, ?string $accountKey, bool $trusted = false): ?DistributedAttackAssessment
    {
        try {
            $config = $this->settings->protectionConfig();
            if (!$this->entitlement->isPro() || !$config->enabled || !$config->distributedEnabled || $trusted || null === ($ip = ClientIpResolver::canonicalise($ip))) {
                return null;
            }

            $now = $this->clock->now()->getTimestamp();
            $network = $this->network($ip);
            $site = $this->repository->observe('site', 'site', $ip, $accountKey, $network, $now, $config->distributedWindowSeconds);
            if (null !== $accountKey) {
                $this->repository->observe('account', $accountKey, $ip, $accountKey, $network, $now, $config->distributedWindowSeconds);
            }
            if (null !== $routeFamily) {
                $routeFamily = $this->routeFamily($routeFamily);
                $this->repository->observe('route', $routeFamily, $ip, $accountKey, $network, $now, $config->distributedWindowSeconds);
            }
            // Network concentration is retained as a bounded bitmap on the site,
            // rather than one row per network, so a botnet cannot create a row
            // for every segment it touches.

            if (null !== $site) {
                $this->reputation?->observe($ip, 'distributed_activity', 1, 'Participated in a coordinated hostile activity window');
            }

            $assessments = [];
            if (null !== $accountKey) {
                $assessments[] = $this->assessment('account', $accountKey, 'distributed_account_attack', $config, $now);
            }
            if (null !== $routeFamily) {
                $assessments[] = $this->assessment('route', $routeFamily, 'distributed_route_attack', $config, $now);
            }
            $assessments[] = $this->assessment('site', 'site', 'site_attack_velocity_high', $config, $now);
            $assessments[] = $this->assessment('site', 'site', 'password_spray_detected', $config, $now, true);

            foreach ($assessments as $assessment) {
                if (null !== $assessment && $assessment->isActive()) {
                    $this->reputation?->observe($ip, 'distributed_attack', ReputationScorer::PASSWORD_SPRAY, 'Participated in a confirmed distributed attack campaign');
                    $campaignKey = match ($assessment->dimension) {
                        'account' => $accountKey,
                        'route' => $routeFamily,
                        default => 'site',
                    };
                    $this->escalate($assessment, $campaignKey);

                    return $assessment;
                }
            }
        } catch (\Throwable $e) {
            $this->logger?->warning('Distributed attack correlation failed safe.', ['message' => $e->getMessage()]);
        }

        return null;
    }

    public function targetThrottle(?string $ip, ?string $username): ?DistributedAttackAssessment
    {
        try {
            $config = $this->settings->protectionConfig();
            if (!$this->entitlement->isPro() || !$config->enabled || !$config->distributedEnabled || null === $username || '' === trim($username)) {
                return null;
            }

            return $this->assessment('account', $this->accountKey($username), 'distributed_account_attack', $config, $this->clock->now()->getTimestamp());
        } catch (\Throwable) {
            return null;
        }
    }

    public function observeSuccessfulLogin(?string $ip, ?string $username): bool
    {
        try {
            $config = $this->settings->protectionConfig();
            if (!$this->entitlement->isPro() || !$config->distributedEnabled || null === $username || '' === trim($username)) {
                return false;
            }
            $key = $this->accountKey($username);
            $assessment = $this->assessment('account', $key, 'distributed_account_attack', $config, $this->clock->now()->getTimestamp());
            if (null === $assessment || !$assessment->isActive()) {
                return false;
            }
            $this->repository->recordSuccess('account', $key, $this->clock->now()->getTimestamp(), $config->distributedWindowSeconds);
            $this->events->recordProtectionEvent(EventType::SuccessfulLoginDuringAttack, Severity::Critical, null, null, 'Successful login during an active distributed attack', $this->metadata($assessment));
            $this->notifications?->notify(EventType::SuccessfulLoginDuringAttack, null, 'Successful login during distributed attack', 'A backend login succeeded while a coordinated distributed attack against the same account identifier was active. This is not proof of compromise; review Active Sessions and incident evidence.');

            return true;
        } catch (\Throwable $e) {
            $this->logger?->warning('Distributed successful-login correlation failed.', ['message' => $e->getMessage()]);

            return false;
        }
    }

    public function accountAttackActive(?string $username): bool
    {
        if (null === $username || '' === trim($username)) {
            return false;
        }
        try {
            $config = $this->settings->protectionConfig();
            return null !== $this->assessment('account', $this->accountKey($username), 'distributed_account_attack', $config, $this->clock->now()->getTimestamp());
        } catch (\Throwable) {
            return false;
        }
    }

    /** @return list<DistributedAttackCampaign> */
    public function activeCampaigns(int $limit = 50): array
    {
        try {
            $config = $this->settings->protectionConfig();

            return $this->repository->activeCampaigns($this->clock->now()->getTimestamp(), $config->distributedWindowSeconds, $limit);
        } catch (\Throwable) {
            return [];
        }
    }

    public function purgeExpired(): int
    {
        try {
            $config = $this->settings->protectionConfig();

            return $this->repository->purgeOlderThan($this->clock->now()->getTimestamp() - max(3600, $config->distributedWindowSeconds * 2));
        } catch (\Throwable) {
            return 0;
        }
    }

    public function accountKey(string $username): string
    {
        return hash_hmac('sha256', mb_strtolower(trim(mb_substr($username, 0, 128))), $this->secret);
    }

    private function assessment(string $dimension, string $key, string $type, ProtectionConfig $config, int $now, bool $spray = false): ?DistributedAttackAssessment
    {
        $row = $this->repository->current($dimension, $key, $now, $config->distributedWindowSeconds);
        if (null === $row) {
            return null;
        }
        $sources = BoundedCardinality::count($row['sourceBitmap'] ?? null);
        $targets = BoundedCardinality::count($row['targetBitmap'] ?? null);
        $networks = BoundedCardinality::count($row['networkBitmap'] ?? null);
        $attempts = (int) $row['attempts'];

        $active = $spray
            ? $attempts >= $config->effectiveDistributedSprayTargets() && $targets >= $config->effectiveDistributedSprayTargets() && $sources >= $config->effectiveDistributedSourceThreshold()
            : ('account' === $dimension
                ? $attempts >= $config->effectiveDistributedAccountAttempts() && $sources >= $config->effectiveDistributedSourceThreshold()
                : ('route' === $dimension
                    ? $attempts >= $config->effectiveDistributedRouteThreshold() && $sources >= $config->effectiveDistributedSourceThreshold()
                    : $attempts >= $config->effectiveDistributedSiteThreshold() && $sources >= $config->effectiveDistributedSourceThreshold()));

        if (!$active) {
            return null;
        }

        return new DistributedAttackAssessment(
            type: $type, severity: 'site_attack_velocity_high' === $type ? 'critical' : 'high', dimension: $dimension,
            response: 'account' === $dimension ? 'target_throttle_and_adaptive_challenge' : 'adaptive_challenge_and_route_throttle',
            attempts: $attempts, distinctSources: $sources, distinctTargets: $targets, distinctNetworks: $networks,
            windowSeconds: $config->distributedWindowSeconds, newEscalation: 0 === (int) $row['escalated'],
        );
    }

    private function escalate(DistributedAttackAssessment $assessment, ?string $key): void
    {
        if (!$assessment->newEscalation) {
            return;
        }
        $now = $this->clock->now()->getTimestamp();
        $row = $this->repository->current($assessment->dimension, $key ?? 'site', $now, $assessment->windowSeconds);
        if (null === $row || !$this->repository->markEscalated((int) $row['id'])) {
            return;
        }
        $type = match ($assessment->type) {
            'distributed_account_attack' => EventType::DistributedAccountAttack,
            'password_spray_detected' => EventType::DistributedPasswordSpray,
            'distributed_route_attack' => EventType::DistributedRouteAttack,
            default => EventType::SiteAttackVelocityHigh,
        };
        $this->events->recordProtectionEvent($type, Severity::High, null, null, $this->title($type), $this->metadata($assessment));
        $this->notifications?->notify($type, null, $this->title($type), 'A coordinated hostile campaign crossed the configured distributed-attack threshold. Review Active Protection and incident evidence.');
    }

    /** @return array<string,scalar> */
    private function metadata(DistributedAttackAssessment $assessment): array
    {
        return ['dimension' => $assessment->dimension, 'attempts' => $assessment->attempts, 'distinctSources' => $assessment->distinctSources, 'distinctTargets' => $assessment->distinctTargets, 'distinctNetworks' => $assessment->distinctNetworks, 'windowSeconds' => $assessment->windowSeconds, 'response' => $assessment->response];
    }

    private function title(EventType $type): string
    {
        return match ($type) {
            EventType::DistributedAccountAttack => 'Distributed account attack detected',
            EventType::DistributedPasswordSpray => 'Distributed password spray detected',
            EventType::DistributedRouteAttack => 'Distributed route attack detected',
            default => 'High site-wide attack velocity detected',
        };
    }

    private function routeFamily(string $route): string
    {
        $route = strtolower(trim($route));
        $route = preg_replace('/[?#].*$/', '', $route) ?: $route;
        $route = '/'.ltrim($route, '/');
        if (str_contains($route, 'login') || str_starts_with($route, '/contao')) return 'backend_login';
        if (str_contains($route, 'password') || str_contains($route, 'reset')) return 'password_reset';
        if (str_contains($route, '.git')) return 'git_probe';
        if (str_contains($route, 'wp-login') || str_contains($route, 'wp-admin')) return 'wordpress_probe';
        return substr($route, 0, self::ROUTE_MAX);
    }

    private function network(string $ip): string
    {
        $packed = inet_pton($ip);
        if (false === $packed) return 'unknown';
        $bytes = strlen($packed) === 4 ? 3 : 8;
        return strtolower((string) inet_ntop(substr($packed, 0, $bytes).str_repeat("\0", strlen($packed) - $bytes))).(strlen($packed) === 4 ? '/24' : '/64');
    }
}
