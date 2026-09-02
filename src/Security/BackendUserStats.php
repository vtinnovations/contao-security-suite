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

namespace Vtinnovations\ContaoSecuritySuite\Security;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Computes a {@see BackendUserSnapshot} from tl_user. One place resolves user
 * counts, active state and 2FA coverage so the inventory check, the 2FA check
 * and the dashboard's live metrics never disagree.
 *
 * "Active" means: not disabled and (if a start/stop window is set) currently
 * within it — the same rule Contao applies when authenticating.
 */
final class BackendUserStats
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly bool $enforceBackendTwoFactor,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function snapshot(): BackendUserSnapshot
    {
        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT admin, disable, useTwoFactor, start, stop FROM tl_user',
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read the backend user inventory.', ['message' => $e->getMessage()]);

            return BackendUserSnapshot::unavailable($this->enforceBackendTwoFactor);
        }

        $now = $this->clock->now()->getTimestamp();
        $total = $disabled = $admins = $activeAdmins = 0;
        $twoFactorUsers = $activeTwoFactorUsers = $activeTwoFactorAdmins = $active = 0;

        foreach ($rows as $row) {
            ++$total;
            $isAdmin = (bool) $row['admin'];
            $hasTwoFactor = (bool) $row['useTwoFactor'];

            if ($isAdmin) {
                ++$admins;
            }

            if ($hasTwoFactor) {
                ++$twoFactorUsers;
            }

            $isActive = !(bool) $row['disable'] && $this->withinWindow($row['start'], $row['stop'], $now);

            if (!$isActive) {
                if ((bool) $row['disable']) {
                    ++$disabled;
                }

                continue;
            }

            ++$active;

            if ($isAdmin) {
                ++$activeAdmins;
            }

            if ($hasTwoFactor) {
                ++$activeTwoFactorUsers;

                if ($isAdmin) {
                    ++$activeTwoFactorAdmins;
                }
            }
        }

        return new BackendUserSnapshot(
            total: $total,
            active: $active,
            disabled: $disabled,
            admins: $admins,
            activeAdmins: $activeAdmins,
            twoFactorUsers: $twoFactorUsers,
            activeTwoFactorUsers: $activeTwoFactorUsers,
            activeTwoFactorAdmins: $activeTwoFactorAdmins,
            enforceBackendTwoFactor: $this->enforceBackendTwoFactor,
            available: true,
        );
    }

    private function withinWindow(mixed $start, mixed $stop, int $now): bool
    {
        $start = is_numeric($start) ? (int) $start : 0;
        $stop = is_numeric($stop) ? (int) $stop : 0;

        if ($start > 0 && $start > $now) {
            return false;
        }

        if ($stop > 0 && $stop <= $now) {
            return false;
        }

        return true;
    }
}
