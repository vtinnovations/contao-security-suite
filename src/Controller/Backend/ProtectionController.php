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

namespace Vtinnovations\ContaoSecuritySuite\Controller\Backend;

use Contao\BackendUser;
use Contao\CoreBundle\Csrf\ContaoCsrfTokenManager;
use Contao\CoreBundle\Exception\AccessDeniedException;
use Contao\CoreBundle\Exception\InvalidRequestTokenException;
use Contao\CoreBundle\Framework\ContaoFramework;
use Contao\CoreBundle\Security\ContaoCorePermissions;
use Contao\Message;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\RouterInterface;
use Symfony\Component\Security\Csrf\CsrfToken;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ManualBlockInputParser;
use Vtinnovations\ContaoSecuritySuite\Protection\SecurityNotificationService;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownService;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendSessionRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementService;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/**
 * Every state-changing Active Protection action: block a source, unblock one,
 * trust a source, toggle Attack Mode (#19, #20, #21, #23, #25, #42).
 *
 * Guards, in order (#42): POST only + `{action}` whitelisted (route), backend
 * scope + Contao's automatic token check, an explicit token re-check, a Pro
 * entitlement check, the "access the Login Security module" permission, and
 * strict server-side IP / CIDR validation. Never reachable via GET.
 */
final class ProtectionController
{
    public function __construct(
        private readonly IpBlockRepository $blocks,
        private readonly IpMatcher $matcher,
        private readonly SecuritySuiteSettings $settings,
        private readonly SecurityEventRepository $events,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly EntitlementPolicy $entitlement,
        private readonly BackendLockdownService $lockdown,
        private readonly BackendSessionRepository $sessions,
        private readonly SourceReputationRepository $reputation,
        private readonly ExternalEnforcementService $external,
        private readonly string $secret,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
        private readonly \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText $text = new \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText(),
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?ManualBlockInputParser $manualBlockInputs = null,
        private readonly ?ClientIpResolver $clientIp = null,
    ) {
    }

    public function __invoke(Request $request, string $action): RedirectResponse
    {
        $this->guard($request);
        $actor = $this->actor();

        try {
            match ($action) {
                'block' => $this->block($request, $actor),
                'block-current' => $this->blockCurrent($request, $actor),
                'unblock' => $this->unblock($request, $actor),
                'trust' => $this->trust($request, $actor),
                'untrust' => $this->untrust($request, $actor),
                'attack-mode' => $this->attackMode($request, $actor),
                'backend-lockdown' => $this->backendLockdown($request, $actor),
                'terminate-session' => $this->terminateSession($request, $actor),
                'terminate-other-sessions' => $this->terminateOtherSessions($request, $actor),
                'secure-now' => $this->secureNow($request, $actor),
                'external-block' => $this->externalBlock($request),
                'external-unblock' => $this->externalUnblock($request),
                'external-test' => $this->externalTest(),
                default => throw new AccessDeniedException('Unknown protection action.'),
            };
        } catch (AccessDeniedException|InvalidRequestTokenException $e) {
            throw $e;
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite protection action failed.', ['action' => $action, 'message' => $e->getMessage()]);
            Message::addError($this->text->t('prot.failed'));
        }

        return $this->back();
    }

    private function block(Request $request, string $actor): void
    {
        $raw = $request->request->get('target');

        if (!\is_string($raw)) {
            Message::addError($this->text->t('prot.invalidBlock'));

            return;
        }

        $parsed = ($this->manualBlockInputs ?? new ManualBlockInputParser($this->matcher))->parse($raw);

        if ([] !== $parsed->invalidLines) {
            $details = array_map(
                fn (array $line): string => match ($line['reason'] ?? null) {
                    'wildcard_global' => $this->text->t('prot.invalidWildcardGlobal', [$line['number'], $line['value']]),
                    'wildcard_pattern' => $this->text->t('prot.invalidWildcardLine', [$line['number'], $line['value']]),
                    default => $this->text->t('prot.invalidBlockLine', [$line['number'], $line['value']]),
                },
                $parsed->invalidLines,
            );
            Message::addError($this->text->t('prot.invalidBlockLines', [\count($details), implode("\n", $details)]));

            return;
        }

        if ([] === $parsed->targets) {
            Message::addError($this->text->t('prot.invalidBlock'));

            return;
        }

        // Precedence: a trusted source bypasses AUTOMATIC protection, an explicit manual block always
        // wins. Contradictory state must be deliberate, so blocking a trusted source needs a confirmation.
        $trustedTarget = null;
        foreach ($parsed->targets as $target) {
            if ($this->targetIsTrusted($target)) {
                $trustedTarget = $target;
                break;
            }
        }

        if (null !== $trustedTarget && '1' !== (string) $request->request->get('confirm_trusted')) {
            Message::addError($this->text->t('prot.trustedBlockConfirm', [$trustedTarget]));

            return;
        }

        $currentIp = ($this->clientIp ?? new ClientIpResolver())->resolve($request);
        $selfBlock = null !== $currentIp && array_reduce(
            $parsed->targets,
            fn (bool $matches, string $target): bool => $matches || $this->matcher->matches($currentIp, $target),
            false,
        );

        if ($selfBlock && '1' !== (string) $request->request->get('confirm_self_block')) {
            Message::addError($this->text->t('prot.selfBlockConfirm'));

            return;
        }

        $duration = $this->durationSeconds((string) $request->request->get('duration'));
        $blocked = 0;
        $alreadyBlocked = $parsed->duplicateCount;

        foreach ($parsed->targets as $target) {
            $outcome = $this->blocks->manualBlock(
                $target,
                'Manually blocked by '.$actor,
                $actor,
                $duration,
            );

            if (null === $outcome) {
                Message::addError($this->text->t('prot.blockNotStored'));

                return;
            }

            $outcome->created ? ++$blocked : ++$alreadyBlocked;
            $this->events->recordEvent(
                EventType::SourceManualBlocked,
                Severity::Warning,
                'info',
                'active_protection',
                \sprintf('Source manually blocked by %s: %s', $actor, $target),
                array_filter([
                    'target' => $target,
                    'actor' => $actor,
                    'network' => $this->matcher->isNetwork($target) ? '1' : '0',
                    'durationMinutes' => $duration > 0 ? (string) (int) round($duration / 60) : 'permanent',
                ]),
            );
        }

        Message::addConfirmation(
            1 === \count($parsed->targets) && 0 === $parsed->duplicateCount
                ? ($blocked > 0 ? $this->text->t('prot.blocked', [$parsed->targets[0]]) : $this->text->t('prot.blockAlready', [$parsed->targets[0]]))
                : $this->text->t('prot.blockedMany', [$blocked, $alreadyBlocked]),
        );
    }

    /**
     * Blocks the exact address enforcement currently resolves for THIS request — taken from the
     * shared resolver on the server, never from the form — and hands it to the ordinary block path,
     * so the self-block and trusted-source confirmations still apply.
     */
    private function blockCurrent(Request $request, string $actor): void
    {
        $ip = ($this->clientIp ?? new ClientIpResolver())->resolve($request);

        if (null === $ip) {
            Message::addError($this->text->t('prot.currentSourceUnavailable'));

            return;
        }

        $request->request->set('target', $ip);

        $this->block($request, $actor);
    }

    private function unblock(Request $request, string $actor): void
    {
        $id = (int) $request->request->get('id');
        $record = $this->blocks->lift($id, $actor, 'Unblocked by administrator');

        if (null === $record) {
            Message::addError($this->text->t('prot.blockGone'));

            return;
        }

        $this->events->recordEvent(
            EventType::SourceUnblocked,
            Severity::Info,
            'info',
            'active_protection',
            \sprintf('Source unblocked by %s: %s', $actor, $record->target()),
            ['target' => $record->target(), 'actor' => $actor, 'wasRule' => $record->ruleKey],
        );

        Message::addConfirmation($this->text->t('prot.unblocked', [$record->target()]));
    }

    private function trust(Request $request, string $actor): void
    {
        $target = $this->normaliseTarget((string) $request->request->get('target'));

        if (null === $target) {
            Message::addError($this->text->t('prot.invalidTrust'));

            return;
        }

        $current = array_map('strval', (array) $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES));

        if (!\in_array($target, $current, true)) {
            $current[] = $target;
            $result = $this->settings->update([
                SettingSchema::PROTECTION_TRUSTED_SOURCES => implode("\n", $current),
                '__group_active_protection' => '1',
            ], $actor);

            if ([] !== $result->errors) {
                Message::addError($this->text->t('prot.trustFailed', [implode(' ', $result->errors)]));

                return;
            }
        }

        // A trusted source should not stay blocked.
        foreach ($this->blocks->activeBlocks(200) as $block) {
            if ($block->ip === explode('/', $target, 2)[0] || ($block->isNetwork() && $block->cidr === $target)) {
                $this->blocks->lift($block->id, $actor, 'Source added to the trusted list');
            }
        }

        $this->events->recordEvent(
            EventType::SourceTrusted,
            Severity::Info,
            'info',
            'active_protection',
            \sprintf('Source added to the trusted list by %s: %s', $actor, $target),
            ['target' => $target, 'actor' => $actor],
        );

        Message::addConfirmation($this->text->t('prot.trusted', [$target]));
    }

    private function attackMode(Request $request, string $actor): void
    {
        $on = 'on' === (string) $request->request->get('state');

        $result = $this->settings->update([
            SettingSchema::PROTECTION_ATTACK_MODE => $on ? '1' : '0',
            '__group_active_protection' => '1',
        ], $actor);

        if ([] !== $result->errors) {
            Message::addError($this->text->t('prot.attackModeFailed'));

            return;
        }

        $this->events->recordEvent(
            $on ? EventType::AttackModeEnabled : EventType::AttackModeDisabled,
            $on ? Severity::High : Severity::Info,
            'info',
            'active_protection',
            \sprintf('Active Protection Attack Mode %s by %s', $on ? 'enabled' : 'disabled', $actor),
            ['actor' => $actor],
        );
        if ($on) {
            $this->notifications?->notify(EventType::AttackModeEnabled, null, 'Attack Mode activated', 'Attack Mode is active. Protection thresholds are stricter and temporary blocks last longer.');
        }

        Message::addConfirmation($this->text->t($on ? 'prot.attackOn' : 'prot.attackOff'));
    }

    private function untrust(Request $request, string $actor): void
    {
        $target = $this->normaliseTarget((string) $request->request->get('target'));
        if (null === $target) {
            Message::addError($this->text->t('prot.invalidTrust'));

            return;
        }

        $current = array_values(array_filter(array_map('strval', (array) $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES)), static fn (string $entry): bool => $entry !== $target));
        $result = $this->settings->update([
            SettingSchema::PROTECTION_TRUSTED_SOURCES => implode("\n", $current),
            '__group_active_protection' => '1',
        ], $actor);
        if ([] !== $result->errors) {
            Message::addError($this->text->t('prot.trustFailed', [implode(' ', $result->errors)]));

            return;
        }

        $this->events->recordEvent(EventType::SourceUntrusted, Severity::Info, 'info', 'active_protection', \sprintf('Source removed from the trusted list by %s: %s', $actor, $target), ['target' => $target, 'actor' => $actor]);
        Message::addConfirmation($this->text->t('prot.untrusted', [$target]));
    }

    private function backendLockdown(Request $request, string $actor): void
    {
        if ('on' === (string) $request->request->get('state')) {
            try {
                $this->lockdown->enable($request, $actor);
                Message::addConfirmation($this->text->t('prot.lockdownOn'));
            } catch (\Throwable $e) {
                Message::addError($this->text->t('prot.lockdownFailed'));
            }
            return;
        }
        try {
            $this->lockdown->disable($actor);
                Message::addConfirmation($this->text->t('prot.lockdownOffMessage'));
        } catch (\Throwable) { Message::addError($this->text->t('prot.lockdownFailed')); }
    }

    private function terminateSession(Request $request, string $actor): void
    {
        $id = (int) $request->request->get('id');
        $record = null;
        foreach ($this->sessions->active(200) as $candidate) if ($candidate->id === $id) { $record = $candidate; break; }
        if (null === $record) { Message::addError($this->text->t('prot.sessionGone')); return; }
        if ($record->sessionHash === $this->currentSessionHash($request)) { Message::addError($this->text->t('prot.sessionCurrent')); return; }
        if ($this->sessions->terminate($record->id, $actor, 'Terminated from Active Protection')) {
            $this->events->recordProtectionEvent(EventType::SessionTerminated, Severity::Warning, $record->ip, $record->username, 'Backend session terminated', ['sessionId' => (string) $record->id, 'actor' => $actor]);
            $this->notifications?->notify(EventType::SessionTerminated, $record->ip, 'Backend session terminated', 'An administrator terminated a backend session from Active Protection.');
            Message::addConfirmation($this->text->t('prot.sessionTerminated'));
        }
    }

    private function terminateOtherSessions(Request $request, string $actor): void
    {
        $user = $this->security->getUser();
        if (!$user instanceof BackendUser) throw new AccessDeniedException('A current backend user is required.');
        $count = $this->sessions->terminateOthers((int) $user->id, $this->currentSessionHash($request), $actor);
        $this->events->recordProtectionEvent(EventType::SessionTerminated, Severity::Warning, ClientIpResolver::canonicalise($request->getClientIp()), (string) $user->username, 'Other backend sessions terminated', ['count' => $count, 'actor' => $actor]);
        Message::addConfirmation($this->text->t('prot.otherSessionsTerminated', [$count]));
    }

    private function secureNow(Request $request, string $actor): void
    {
        $actions = [];
        if ('1' === (string) $request->request->get('enable_attack_mode')) {
            $this->settings->update([SettingSchema::PROTECTION_ATTACK_MODE => '1', '__group_active_protection' => '1'], $actor);
            $this->events->recordEvent(EventType::AttackModeEnabled, Severity::High, 'success', 'active_protection', 'Attack Mode enabled by Secure backend now', ['actor' => $actor]);
            $actions[] = $this->text->t('prot.attackOn');
        }
        if ('1' === (string) $request->request->get('enable_lockdown')) {
            $this->lockdown->enable($request, $actor);
            $actions[] = $this->text->t('prot.lockdownOn');
        }
        if ('1' === (string) $request->request->get('block_high_risk')) {
            foreach ($this->reputation->recent(50) as $source) {
                if ($source->riskScore < 70 || $this->gateTrusted($source->ip)) continue;
                $this->blocks->manualBlock($source->ip, 'High-risk source blocked by Secure backend now', $actor, 3600);
            }
            $actions[] = $this->text->t('prot.highRiskBlocked');
        }
        if ([] === $actions) { Message::addError($this->text->t('prot.secureNothing')); return; }
        Message::addConfirmation(implode(' ', $actions));
    }

    private function externalBlock(Request $request): void
    {
        $target = (string) $request->request->get('target');
        if (null === ClientIpResolver::canonicalise($target) || str_contains($target, '/')) {
            Message::addError($this->text->t('prot.externalInvalid'));
            return;
        }
        $minutes = max(15, (int) round($this->durationSeconds((string) $request->request->get('duration')) / 60));
        $expires = new \DateTimeImmutable('+'.$minutes.' minutes');
        $result = $this->external->blockNow(ClientIpResolver::canonicalise($target) ?? $target, $expires, 'Administrator-requested edge block');
        Message::addConfirmation($result->success ? $this->text->t('prot.externalBlocked') : $this->text->t('prot.externalFailed'));
    }

    private function externalUnblock(Request $request): void
    {
        $target = ClientIpResolver::canonicalise((string) $request->request->get('target'));
        if (null === $target) { Message::addError($this->text->t('prot.externalInvalid')); return; }
        foreach ($this->external->forIps([$target]) as $record) {
            if ('active' !== $record->status || 'block' !== $record->operation) continue;
            $result = $this->external->unblock($record);
            Message::addConfirmation($result->success ? $this->text->t('prot.externalUnblocked') : $this->text->t('prot.externalFailed'));
            return;
        }
        Message::addError($this->text->t('prot.externalGone'));
    }

    private function externalTest(): void
    {
        $result = $this->external->testConnection();
        Message::addConfirmation($result->success ? $this->text->t('prot.externalConnected') : $this->text->t('prot.externalFailed'));
    }

    private function gateTrusted(string $ip): bool
    {
        return $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES) !== [] && $this->matcher->matchesAny($ip, array_map('strval', (array) $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES)));
    }

    private function currentSessionHash(Request $request): string
    {
        return hash_hmac('sha256', $request->hasSession() ? $request->getSession()->getId() : '', $this->secret);
    }

    private function targetIsTrusted(string $target): bool
    {
        $trusted = array_values(array_filter(array_map('strval', (array) $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES))));

        if ([] === $trusted) {
            return false;
        }

        if (!$this->matcher->isNetwork($target)) {
            return $this->matcher->matchesAny($target, $trusted);
        }

        // A network is "trusted" when it equals a trusted entry or contains one.
        foreach ($trusted as $entry) {
            if ($entry === $target || $this->matcher->matches(explode('/', $entry, 2)[0], $target)) {
                return true;
            }
        }

        return false;
    }

    private function normaliseTarget(string $raw): ?string
    {
        return $this->matcher->canonicalise($raw);
    }

    private function durationSeconds(string $choice): int
    {
        return match ($choice) {
            '15m' => 15 * 60,
            '1h' => 60 * 60,
            '24h' => 24 * 60 * 60,
            default => 0, // permanent / manual
        };
    }

    private function guard(Request $request): void
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the protection action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('Active Protection requires Contao Security Suite Pro.');
        }

        $user = $this->security->getUser();

        if ($user instanceof BackendUser && $user->isAdmin) {
            return;
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Login->value)) {
            throw new AccessDeniedException('Not allowed to manage active protection.');
        }
    }

    private function back(): RedirectResponse
    {
        return new RedirectResponse($this->router->generate('contao_backend', ['do' => SecuritySuiteModule::Login->value]).'#secsuite-protection');
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }
}
