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
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

final class BackendLockdownService
{
    public function __construct(
        private readonly BackendLockdownRepository $repository,
        private readonly SecuritySuiteSettings $settings,
        private readonly EntitlementPolicy $entitlement,
        private readonly ProtectionGate $gate,
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
        private readonly ?SecurityNotificationService $notifications = null,
    ) {
    }

    public function state(): BackendLockdownState
    {
        $state = $this->repository->current();
        if ($state->active && !$state->isActive($this->clock->now()->getTimestamp())) {
            $this->repository->disable('system-expiry');
            return new BackendLockdownState(false, $state->enabledAt, $state->expiresAt, $state->actor);
        }
        return $state;
    }

    public function rejectsLogin(Request $request): bool
    {
        if (!$this->entitlement->isPro() || !$this->state()->isActive($this->clock->now()->getTimestamp())) return false;
        $ip = ClientIpResolver::canonicalise($request->getClientIp());
        $rejected = null !== $ip && !$this->gate->isTrusted($ip);
        if ($rejected) $this->events->recordProtectionEvent(EventType::BackendLockdownRejectedRequest, Severity::Warning, $ip, null, 'Backend Lockdown rejected a login request');
        return $rejected;
    }

    public function enable(Request $request, string $actor): BackendLockdownState
    {
        if (!$this->entitlement->isPro()) throw new \RuntimeException('Backend Lockdown requires Pro.');
        $ip = ClientIpResolver::canonicalise($request->getClientIp());
        if (null === $ip || !$this->gate->isTrusted($ip)) throw new \RuntimeException('The current source must be trusted before Backend Lockdown can be enabled.');
        $expiry = (string) $this->settings->get(SettingSchema::LOCKDOWN_EXPIRY);
        $now = $this->clock->now()->getTimestamp();
        $expiresAt = match ($expiry) { '30m' => $now + 1800, '1h' => $now + 3600, '4h' => $now + 14400, default => null };
        $state = $this->repository->enable($expiresAt, $actor);
        if (!$state->active) throw new \RuntimeException('The lockdown state could not be persisted.');
        $this->events->recordEvent(EventType::BackendLockdownEnabled, Severity::Critical, 'success', 'active_protection', 'Backend Lockdown enabled', ['actor' => $actor, 'expiresAt' => $expiresAt]);
        $this->notifications?->notify(EventType::BackendLockdownEnabled, $ip, 'Backend Lockdown enabled', 'Application-level Backend Lockdown now permits new backend authentication only from trusted sources.');
        return $state;
    }

    public function disable(string $actor): void
    {
        if (!$this->entitlement->isPro()) throw new \RuntimeException('Backend Lockdown requires Pro.');
        if ($this->repository->disable($actor)) {
            $this->events->recordEvent(EventType::BackendLockdownDisabled, Severity::Info, 'success', 'active_protection', 'Backend Lockdown disabled', ['actor' => $actor]);
            $this->notifications?->notify(EventType::BackendLockdownDisabled, null, 'Backend Lockdown disabled', 'Application-level Backend Lockdown was disabled.');
        }
    }
}
