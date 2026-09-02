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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;

/**
 * Two-factor authentication coverage for active backend users, from real
 * tl_user data plus Contao's global backend-enforcement setting
 * (contao.security.two_factor.enforce_backend).
 *
 *  - enforcement on, or every active user covered -> passed
 *  - an active administrator without 2FA          -> failed (high)
 *  - only non-admin active users without 2FA      -> warning (medium)
 */
final class BackendTwoFactorCheck implements SecurityCheck
{
    private const WEIGHT = 20;

    public function __construct(private readonly BackendUserStats $stats)
    {
    }

    public function key(): string
    {
        return 'authentication.backend_2fa';
    }

    public function category(): string
    {
        return CheckCategory::AUTHENTICATION;
    }

    public function run(): CheckResult
    {
        $s = $this->stats->snapshot();

        if (!$s->available) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                'Backend two-factor authentication',
                'The backend user table could not be read, so 2FA coverage is unknown.',
            );
        }

        $evidence = [
            \sprintf('%d of %d active backend users use 2FA', $s->activeTwoFactorUsers, $s->active),
            \sprintf('%d of %d active administrators use 2FA', $s->activeTwoFactorAdmins, $s->activeAdmins),
            'Global backend enforcement (contao.security.two_factor.enforce_backend): '.($s->enforceBackendTwoFactor ? 'on' : 'off'),
        ];

        if ($s->enforceBackendTwoFactor) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                self::WEIGHT,
                'Two-factor authentication is enforced for the backend',
                'Contao is configured to require two-factor authentication for every backend user.',
                $evidence,
            );
        }

        if (0 === $s->active) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                'Backend two-factor authentication',
                'There are no active backend users to assess.',
                $evidence,
            );
        }

        $adminsWithout = $s->activeAdminsWithoutTwoFactor();
        $usersWithout = $s->activeUsersWithoutTwoFactor();

        if ($adminsWithout > 0) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                self::WEIGHT,
                Severity::High,
                \sprintf('%d of %d administrators do not use two-factor authentication', $adminsWithout, $s->activeAdmins),
                'Administrator accounts without 2FA are the highest-value target for credential attacks. Enable 2FA for every administrator, or turn on global backend enforcement.',
                $evidence,
                'tl_user',
                RemediationType::Guided,
            );
        }

        if ($usersWithout > 0) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                self::WEIGHT,
                Severity::Medium,
                \sprintf('%d of %d backend users do not use two-factor authentication', $usersWithout, $s->active),
                'All administrators are covered, but some non-administrator backend users are not. Consider enabling 2FA for everyone or turning on global backend enforcement.',
                $evidence,
                'tl_user',
                RemediationType::Guided,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::AUTHENTICATION,
            self::WEIGHT,
            'All active backend users use two-factor authentication',
            \sprintf('Every one of the %d active backend user(s) has 2FA enabled.', $s->active),
            $evidence,
        );
    }
}
