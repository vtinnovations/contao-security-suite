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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Guidance;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Users\AccountConcern;
use Vtinnovations\ContaoSecuritySuite\Users\BackendAccountDirectory;
use Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * Deep links and exact steps for the human-only user findings.
 *
 *  - 2FA: the Suite never enrols anyone — the guidance names every affected account, links to
 *    its Contao record and tells the account holder where to enrol;
 *  - administrator hygiene / broad groups: the Suite never removes a permission — the guidance
 *    links straight to the exact user or group that needs a decision.
 */
final class UserGuidance implements GuidanceSource
{
    private const KEYS = ['authentication.backend_2fa', 'users.admin_hygiene', 'users.privileged_groups'];

    public function __construct(
        private readonly BackendAccountDirectory $accounts,
        private readonly UserAccessOverview $overview,
        private readonly UrlGeneratorInterface $urlGenerator,
        private readonly RemediationText $text = new RemediationText(),
    ) {
    }

    public function supports(string $checkKey): bool
    {
        return \in_array($checkKey, self::KEYS, true);
    }

    public function guide(FindingRecord $finding): RemediationGuidance
    {
        return match ($finding->checkKey) {
            'authentication.backend_2fa' => $this->twoFactor(),
            'users.admin_hygiene' => $this->hygiene(),
            default => $this->groups(),
        };
    }

    private function twoFactor(): RemediationGuidance
    {
        $links = [];
        $names = [];

        foreach ($this->accounts->accounts() as $account) {
            if ($account->isActive && !$account->hasTwoFactor && $account->isAdmin) {
                $names[] = $account->username;
                $links[] = ['label' => $this->text->t('guide.openUser', [$account->username]), 'url' => $this->userUrl($account->id)];
            }
        }

        foreach ($this->accounts->accounts() as $account) {
            if ($account->isActive && !$account->hasTwoFactor && !$account->isAdmin && \count($links) < 25) {
                $links[] = ['label' => $this->text->t('guide.openUser', [$account->username]), 'url' => $this->userUrl($account->id)];
            }
        }

        return new RemediationGuidance(
            [
                [] === $names ? $this->text->t('guide.twoFactorUsers') : $this->text->t('guide.twoFactorAdmins', [implode(', ', $names)]),
                $this->text->t('guide.twoFactorHow'),
                $this->text->t('guide.twoFactorEnforce'),
            ],
            $this->backendUrl(['do' => 'security']),
            'configureTwoFactor',
            $this->text->t('guide.reason.twoFactor'),
            $links,
        );
    }

    private function hygiene(): RemediationGuidance
    {
        $links = [];
        $steps = [];

        foreach ($this->overview->auditConcerns() as $concern) {
            if (!\in_array($concern->reasonKey, ['dormant_admin', 'disabled_admin', 'high_admin_count', 'targeted_admin', 'predictable_admin'], true)) {
                continue;
            }

            $steps[] = $concern->subject.' — '.$concern->detail;

            if (null !== $concern->accountId && $concern->accountId > 0) {
                $links[] = ['label' => $this->text->t('guide.openUser', [$concern->subject]), 'url' => $this->userUrl($concern->accountId)];
            }
        }

        $steps[] = $this->text->t('guide.hygieneDecision');

        return new RemediationGuidance($steps, $this->backendUrl(['do' => 'user']), 'reviewPermissions', $this->text->t('guide.reason.adminDecision'), \array_slice($links, 0, 25));
    }

    private function groups(): RemediationGuidance
    {
        $links = [];
        $steps = [];

        /** @var AccountConcern $concern */
        foreach ($this->overview->auditConcerns() as $concern) {
            if ('broad_group' !== $concern->reasonKey) {
                continue;
            }

            $steps[] = $concern->subject.' — '.$concern->detail;

            if (null !== $concern->accountId && $concern->accountId > 0) {
                $links[] = ['label' => $this->text->t('guide.openGroup', [$concern->subject]), 'url' => $this->groupUrl($concern->accountId)];
            }
        }

        $steps[] = $this->text->t('guide.groupsDecision');

        return new RemediationGuidance($steps, $this->backendUrl(['do' => 'group']), 'reviewPermissions', $this->text->t('guide.reason.adminDecision'), \array_slice($links, 0, 25));
    }

    private function userUrl(int $accountId): string
    {
        return $this->urlGenerator->generate('contao_backend', ['do' => 'user', 'act' => 'edit', 'id' => $accountId]);
    }

    private function groupUrl(int $groupId): string
    {
        return $this->urlGenerator->generate('contao_backend', ['do' => 'group', 'act' => 'edit', 'id' => $groupId]);
    }

    /**
     * Contao keeps the backend module selector in the query string, while the
     * route prefix is configurable. Always let Contao generate that URL.
     *
     * @param array<string, int|string> $parameters
     */
    private function backendUrl(array $parameters): string
    {
        return $this->urlGenerator->generate('contao_backend', $parameters);
    }
}
