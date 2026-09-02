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
 * Flags backend groups with broad administrative access (account management,
 * system settings, template/theme editing) that have members, so the
 * permission design can be reviewed. Wording is deliberately "review
 * recommended" — a broad group is not automatically insecure.
 */
final class PrivilegedGroupReviewCheck implements SecurityCheck
{
    private const WEIGHT = 6;

    public function __construct(private readonly UserAccessOverview $overview)
    {
    }

    public function key(): string
    {
        return 'users.privileged_groups';
    }

    public function category(): string
    {
        return CheckCategory::USER_SECURITY;
    }

    public function run(): CheckResult
    {
        if ($this->overview->accountTableUnavailable()) {
            return CheckResult::info($this->key(), CheckCategory::USER_SECURITY, 'Backend group permissions', 'The backend user tables could not be read.');
        }

        $broad = array_values(array_filter(
            $this->overview->auditConcerns(),
            static fn ($c): bool => 'broad_group' === $c->reasonKey,
        ));

        if ([] === $broad) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::USER_SECURITY,
                self::WEIGHT,
                'No broadly privileged backend groups in use',
                'No non-administrator group combines account management, system settings or template editing with active members.',
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::USER_SECURITY,
            self::WEIGHT,
            Severity::Low,
            \sprintf('%d backend group(s) with broad access should be reviewed', \count($broad)),
            'One or more backend groups grant broad administrative capabilities to their members. Confirm each capability is genuinely required, and split responsibilities into narrower groups where possible.',
            array_map(static fn ($c): string => $c->subject.' — '.$c->detail, $broad),
            'tl_user_group',
            RemediationType::Manual,
        );
    }
}
