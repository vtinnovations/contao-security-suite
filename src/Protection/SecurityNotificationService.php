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
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/** Uses Contao's configured mailer; a mail failure is deliberately fail-safe. */
final class SecurityNotificationService
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly NotificationRepository $cooldowns,
        private readonly SecurityEventRepository $events,
        private readonly EntitlementPolicy $entitlement,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?TranslatorInterface $translator = null,
    ) {}

    public function notify(EventType $trigger, ?string $ip, string $title, string $body): void
    {
        if (!$this->entitlement->isPro() || !(bool) $this->settings->get(SettingSchema::NOTIFICATIONS_ENABLED)) { return; }
        if (!$this->enabledFor($trigger)) { return; }
        $recipients = array_values(array_filter(array_map('trim', preg_split('/[;,\r\n]+/', (string) $this->settings->get(SettingSchema::NOTIFICATION_RECIPIENTS)) ?: []), static fn (string $v): bool => false !== filter_var($v, FILTER_VALIDATE_EMAIL)));
        if ([] === $recipients) { return; }
        $key = $trigger->value.'|'.($ip ?? 'global');
        if (!$this->cooldowns->claim($key, (int) $this->settings->get(SettingSchema::NOTIFICATION_COOLDOWN_MINUTES) * 60)) {
            $this->events->recordProtectionEvent(EventType::NotificationSuppressed, Severity::Info, $ip, null, 'Security notification suppressed by cooldown', ['trigger' => $trigger->value]);
            return;
        }
        try {
            [$title, $body] = $this->localizedMessage($trigger, $title, $body);
            $mail = new \Contao\Email();
            $mail->subject('[Contao Security Suite] '.$title);
            $mail->text($body);
            $mail->sendTo(...$recipients);
            $this->events->recordProtectionEvent(EventType::NotificationSent, Severity::Info, $ip, null, 'Security notification sent', ['trigger' => $trigger->value]);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite notification failed; protection continues.', ['message' => $e->getMessage()]);
        }
    }

    private function enabledFor(EventType $trigger): bool
    {
        return match ($trigger) {
            EventType::SourceAutoBlocked, EventType::PasswordSprayBlocked, EventType::RepeatOffenderDetected => (bool) $this->settings->get(SettingSchema::NOTIFY_BLOCKS),
            EventType::MaliciousPathProbe, EventType::ProbeAttackDetected, EventType::FrontendRateLimited, EventType::PasswordResetRateLimited,
            EventType::DistributedAccountAttack, EventType::DistributedPasswordSpray, EventType::DistributedRouteAttack,
            EventType::SiteAttackVelocityHigh, EventType::DistributedAttackEscalated => (bool) $this->settings->get(SettingSchema::NOTIFY_ATTACKS),
            EventType::DangerousUploadBlocked => (bool) $this->settings->get(SettingSchema::NOTIFY_UPLOADS),
            EventType::LoginSucceeded, EventType::SuccessfulLoginDuringAttack => (bool) $this->settings->get(SettingSchema::NOTIFY_SUCCESS_AFTER_ATTACK),
            EventType::ChallengeFailed => (bool) $this->settings->get(SettingSchema::NOTIFY_ATTACKS),
            default => true,
        };
    }

    /** @return array{0:string,1:string} */
    private function localizedMessage(EventType $trigger, string $fallbackTitle, string $fallbackBody): array
    {
        $key = match ($trigger) {
            EventType::SourceAutoBlocked => 'automaticBlock',
            EventType::PasswordSprayBlocked => 'passwordSpray',
            EventType::RepeatOffenderDetected => 'repeatOffender',
            EventType::MaliciousPathProbe => 'pathProbe',
            EventType::ProbeAttackDetected => 'probeAttack',
            EventType::FrontendRateLimited => 'frontendRateLimit',
            EventType::PasswordResetRateLimited => 'passwordResetRateLimit',
            EventType::DangerousUploadBlocked => 'dangerousUpload',
            EventType::LoginSucceeded => 'loginAfterAttack',
            EventType::AttackModeEnabled => 'attackMode',
            EventType::ChallengeFailed => 'challengeFailure',
            EventType::DistributedAccountAttack => 'distributedAccount',
            EventType::DistributedPasswordSpray => 'distributedSpray',
            EventType::DistributedRouteAttack => 'distributedRoute',
            EventType::SiteAttackVelocityHigh, EventType::DistributedAttackEscalated => 'siteVelocity',
            EventType::SuccessfulLoginDuringAttack => 'successfulDistributed',
            EventType::SessionAnomalyDetected => 'sessionAnomaly',
            EventType::BackendLockdownEnabled, EventType::BackendLockdownDisabled => 'lockdown',
            default => null,
        };
        if (null === $key || null === $this->translator) {
            return [$fallbackTitle, $fallbackBody];
        }

        $title = $this->translator->trans('MSC.securitySuite.protection.notifications.'.$key.'.title', [], 'contao_default');
        $body = $this->translator->trans('MSC.securitySuite.protection.notifications.'.$key.'.body', [], 'contao_default');

        return [
            $title === 'MSC.securitySuite.protection.notifications.'.$key.'.title' ? $fallbackTitle : $title,
            $body === 'MSC.securitySuite.protection.notifications.'.$key.'.body' ? $fallbackBody : $body,
        ];
    }
}
