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

/** Emits safe, structured application signals for an external Fail2ban jail. */
final class Fail2banSignalWriter
{
    public function __construct(private readonly ?LoggerInterface $logger = null)
    {
    }

    public function blocked(string $ip, string $attackType, string $action, ?int $eventId = null): void
    {
        $this->logger?->warning('SECURITY_SUITE_PROTECTION event=blocked ip='.$ip.' attack='.preg_replace('/[^a-z0-9_-]/i', '', $attackType).' action='.preg_replace('/[^a-z0-9_-]/i', '', $action).' event_id='.(string) ($eventId ?? 0));
    }
}
