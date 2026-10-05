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
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/** Chooses an optional provider and keeps external calls off hostile request paths. */
final class ExternalEnforcementService
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly EntitlementPolicy $entitlement,
        private readonly ExternalEnforcementRepository $repository,
        private readonly CloudflareEnforcementProvider $cloudflare,
        private readonly NullExternalEnforcementProvider $null,
        private readonly SecurityEventRepository $events,
        private readonly Fail2banSignalWriter $signals,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function provider(): ExternalEnforcementProviderInterface
    {
        try {
            if ($this->entitlement->isPro() && $this->settings->externalEnforcementEnabled() && 'cloudflare' === $this->settings->externalEnforcementProvider()) return $this->cloudflare;
        } catch (\Throwable $e) { $this->logger?->debug('External enforcement is unavailable.', ['message' => $e->getMessage()]); }
        return $this->null;
    }

    public function status(): array
    {
        $provider = $this->provider();
        return ['enabled' => $provider->isConfigured(), 'provider' => $provider->providerName(), 'configured' => $provider->isConfigured(), 'capabilities' => $provider->describeCapabilities()];
    }

    public function queueAutomatic(string $ip, int $riskScore, string $reason, ?int $expiresAt, bool $attackMode = false): ?ExternalEnforcementRecord
    {
        if (!$this->eligible($riskScore, $attackMode)) return null;
        $provider = $this->provider();
        if (!$provider->isConfigured() || !$provider->supportsBlock()) return null;
        return $this->repository->queueBlock($ip, $provider->providerName(), $expiresAt, $reason);
    }

    public function queueManual(string $ip, ?int $expiresAt, string $reason): ?ExternalEnforcementRecord
    {
        if (!$this->entitlement->isPro()) return null;
        $provider = $this->provider();
        if (!$provider->isConfigured() || !$provider->supportsBlock()) return null;
        return $this->repository->queueBlock($ip, $provider->providerName(), $expiresAt, $reason);
    }

    public function blockNow(string $ip, ?\DateTimeImmutable $expiresAt, string $reason): ExternalActionResult
    {
        if (!$this->entitlement->isPro()) return ExternalActionResult::failed('none', 'block', 'External enforcement requires Contao Security Suite Pro.', false);
        $provider = $this->provider();
        $result = $provider->blockIp($ip, $expiresAt, $reason);
        $this->recordResult($result, $ip);
        if ($result->success && null !== $result->externalId) {
            $row = $this->repository->queueBlock($ip, $provider->providerName(), $expiresAt?->getTimestamp(), $reason);
            if (null !== $row) $this->repository->markActive($row->id, $result->externalId);
        }
        return $result;
    }

    public function unblock(ExternalEnforcementRecord $record): ExternalActionResult
    {
        if (!$this->entitlement->isPro()) return ExternalActionResult::failed('none', 'unblock', 'External enforcement requires Contao Security Suite Pro.', false);
        $provider = $this->provider();
        if ($provider->providerName() !== $record->provider || null === $record->externalId) return ExternalActionResult::failed($provider->providerName(), 'unblock', 'The configured provider does not own this block.', false);
        $result = $provider->unblock($record->externalId);
        $this->recordResult($result, $record->ip);
        if ($result->success) $this->repository->markExpired($record->id);
        return $result;
    }

    public function testConnection(): ExternalActionResult
    {
        if (!$this->entitlement->isPro()) return ExternalActionResult::failed('none', 'test', 'External enforcement requires Contao Security Suite Pro.', false);
        return $this->provider()->testConnection();
    }

    /** @return array{processed:int,successful:int,failed:int,expired:int} */
    public function processPending(int $limit = 20): array
    {
        // A paid capability must not run from cron on a Free / unlicensed installation.
        if (!$this->entitlement->isPro()) return ['processed' => 0, 'successful' => 0, 'failed' => 0, 'expired' => 0];
        $provider = $this->provider();
        $result = ['processed' => 0, 'successful' => 0, 'failed' => 0, 'expired' => 0];
        foreach ($this->repository->dueForExpiry($limit) as $record) {
            ++$result['processed'];
            $action = $this->unblock($record);
            if ($action->success) ++$result['expired']; else { $this->repository->markFailed($record->id, $action->message); ++$result['failed']; }
        }
        if (!$provider->isConfigured()) return $result;
        foreach ($this->repository->pending($limit) as $record) {
            ++$result['processed'];
            if ('unblock' === $record->operation) {
                $action = $this->unblock($record);
            } else {
                $action = $provider->blockIp($record->ip, null !== $record->expiresAt ? (new \DateTimeImmutable())->setTimestamp($record->expiresAt) : null, $record->reason);
                if ($action->success && null !== $action->externalId) $this->repository->markActive($record->id, $action->externalId);
                $this->recordResult($action, $record->ip);
            }
            if ($action->success) ++$result['successful']; else { $this->repository->markFailed($record->id, $action->message); ++$result['failed']; }
        }
        return $result;
    }

    /** @return list<ExternalEnforcementRecord> */
    public function forIps(array $ips): array { return $this->repository->forIps($ips); }

    private function eligible(int $riskScore, bool $attackMode): bool
    {
        try {
            if (!$this->entitlement->isPro() || !$this->settings->externalAutoEscalationEnabled()) return false;
            $threshold = $this->settings->externalEscalationThreshold();
            if ($attackMode) $threshold = max(40, $threshold - 10);
            return $riskScore >= $threshold;
        } catch (\Throwable) { return false; }
    }

    private function recordResult(ExternalActionResult $result, string $ip): void
    {
        $this->events->recordProtectionEvent($result->success ? EventType::ExternalBlockConfirmed : EventType::ExternalBlockFailed, $result->success ? Severity::Warning : Severity::Info, $ip, null, $result->message, ['provider' => $result->provider, 'operation' => $result->operation]);
        if ($result->success && 'block' === $result->operation) $this->signals->blocked($ip, 'external', 'edge');
    }
}
