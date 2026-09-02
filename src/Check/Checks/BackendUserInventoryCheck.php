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
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;

/**
 * Reports the backend user inventory: total, active, disabled and administrator
 * counts. Informational — the security verdicts about these accounts live in
 * the dedicated 2FA and (later) privilege / dormant-account checks.
 */
final class BackendUserInventoryCheck implements SecurityCheck
{
    public function __construct(private readonly BackendUserStats $stats)
    {
    }

    public function key(): string
    {
        return 'users.inventory';
    }

    public function category(): string
    {
        return CheckCategory::USER_SECURITY;
    }

    public function run(): CheckResult
    {
        $snapshot = $this->stats->snapshot();

        if (!$snapshot->available) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::USER_SECURITY,
                'Backend user inventory',
                'The backend user table could not be read.',
            );
        }

        return CheckResult::info(
            $this->key(),
            CheckCategory::USER_SECURITY,
            'Backend user inventory',
            \sprintf(
                '%d backend user account(s): %d active, %d disabled, %d administrator(s).',
                $snapshot->total,
                $snapshot->active,
                $snapshot->disabled,
                $snapshot->admins,
            ),
            [
                'Total accounts: '.$snapshot->total,
                'Active accounts: '.$snapshot->active,
                'Disabled accounts: '.$snapshot->disabled,
                'Administrators: '.$snapshot->admins.' ('.$snapshot->activeAdmins.' active)',
            ],
        );
    }
}
