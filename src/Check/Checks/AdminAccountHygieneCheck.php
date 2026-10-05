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
use Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview;

/**
 * Administrator-account hygiene from real tl_user data: too many administrators,
 * administrators not seen for months, disabled accounts that still hold
 * administrator status, and administrator usernames repeatedly targeted by
 * failed backend logins.
 *
 * The dedicated 2FA verdict stays in authentication.backend_2fa; this check
 * covers everything else and never overlaps its severity.
 */
final class AdminAccountHygieneCheck implements SecurityCheck
{
    private const WEIGHT = 15;

    public function __construct(private readonly UserAccessOverview $overview)
    {
    }

    public function key(): string
    {
        return 'users.admin_hygiene';
    }

    public function category(): string
    {
        return CheckCategory::USER_SECURITY;
    }

    public function run(): CheckResult
    {
        if ($this->overview->accountTableUnavailable()) {
            return CheckResult::info($this->key(), CheckCategory::USER_SECURITY, 'Administrator account hygiene', 'The backend user table could not be read.');
        }

        $relevant = array_values(array_filter(
            $this->overview->auditConcerns(),
            static fn ($c): bool => \in_array($c->reasonKey, ['dormant_admin', 'disabled_admin', 'high_admin_count', 'targeted_admin', 'predictable_admin'], true),
        ));

        if ([] === $relevant) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::USER_SECURITY,
                self::WEIGHT,
                'Administrator accounts look healthy',
                'No stale, disabled-but-privileged or heavily targeted administrator accounts were found, and the number of administrators is reasonable.',
            );
        }

        $evidence = array_map(static fn ($c): string => $c->subject.' — '.$c->detail, $relevant);
        $highest = Severity::Low;
        foreach ($relevant as $c) {
            if ($c->severity->rank() > $highest->rank()) {
                $highest = $c->severity;
            }
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::USER_SECURITY,
            self::WEIGHT,
            $highest,
            \sprintf('%d administrator-account concern(s) need review', \count($relevant)),
            'Review the administrator accounts flagged below in Users & Access. Reduce the number of full administrators, remove admin status from disabled or unused accounts, and confirm 2FA on any targeted username.',
            $evidence,
            'tl_user',
            RemediationType::Manual,
        );
    }
}
