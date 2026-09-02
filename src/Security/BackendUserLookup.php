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

/**
 * Resolves an attempted backend username against tl_user, so a failed login can
 * record whether it targeted a real account and whether that account is an
 * administrator.
 *
 * Reads one row (id, admin, disable) — never the password hash, secret or any
 * other sensitive column. Fails safe: on any error the username is treated as
 * unknown rather than blocking login recording.
 */
final class BackendUserLookup
{
    public function __construct(
        private readonly Connection $connection,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function resolve(?string $username): BackendUserInfo
    {
        $username = null !== $username ? trim($username) : '';

        if ('' === $username || mb_strlen($username) > 128) {
            return BackendUserInfo::unknown($username);
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT id, admin, disable FROM tl_user WHERE LOWER(username) = LOWER(:username) LIMIT 1',
                ['username' => $username],
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not resolve a backend username.', ['message' => $e->getMessage()]);

            return BackendUserInfo::unknown($username);
        }

        if (false === $row) {
            return BackendUserInfo::unknown($username);
        }

        return new BackendUserInfo(
            username: $username,
            id: (int) $row['id'],
            exists: true,
            isAdmin: (bool) $row['admin'],
            isDisabled: (bool) $row['disable'],
        );
    }
}
