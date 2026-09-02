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

namespace Vtinnovations\ContaoSecuritySuite\LoginIntelligence;

use Vtinnovations\ContaoSecuritySuite\Enum\LoginThreatKind;

/**
 * Turns a {@see LoginThreat} into a cautious, evidence-based sentence. One place
 * owns this wording so the dashboard card and the Login Security screen phrase a
 * cluster identically — and always as "Possible ...", never as a compromise.
 */
final class LoginThreatNarrator
{
    public function headline(LoginThreat $threat): string
    {
        return match ($threat->kind) {
            LoginThreatKind::BruteForce => 'Possible brute-force activity',
            LoginThreatKind::CredentialStuffing => 'Possible distributed credential-stuffing activity',
            LoginThreatKind::PasswordSpraying => 'Possible password-spraying activity',
        };
    }

    public function assessment(LoginThreat $threat): string
    {
        $target = null !== $threat->username
            ? \sprintf(
                'username "%s"%s',
                $threat->username,
                $threat->targetIsAdmin ? ' (a valid administrator account)' : ($threat->targetExists ? ' (a valid account)' : ' (no such account)'),
            )
            : \sprintf('IP %s', $threat->ip);

        return match ($threat->kind) {
            LoginThreatKind::BruteForce => \sprintf(
                'Possible brute-force activity: %d failed backend logins against %s from %d source address(es) in the last %d days.',
                $threat->attempts,
                $target,
                $threat->distinctIps,
                $threat->windowDays,
            ),
            LoginThreatKind::CredentialStuffing => \sprintf(
                'Possible distributed credential-stuffing activity: %d failed backend logins against %s from %d source addresses in the last %d days. Many source addresses, one username, no success.',
                $threat->attempts,
                $target,
                $threat->distinctIps,
                $threat->windowDays,
            ),
            LoginThreatKind::PasswordSpraying => \sprintf(
                'Possible password-spraying activity: %s attempted %d different usernames (%d failed logins) in the last %d days.',
                $target,
                $threat->distinctUsernames,
                $threat->attempts,
                $threat->windowDays,
            ),
        };
    }
}
