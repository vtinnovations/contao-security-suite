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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A single recorded security event, used by both the "Recent Security Events"
 * list and the combined security timeline.
 */
final readonly class SecurityEvent
{
    /**
     * @param array<string, scalar|null> $metadata
     */
    public function __construct(
        public string $id,
        public \DateTimeImmutable $timestamp,
        public EventType $type,
        public Severity $severity,
        public string $title,
        public ?string $detail = null,
        public ?string $username = null,
        public ?string $ip = null,
        public ?string $source = null,
        public array $metadata = [],
    ) {
    }

    public function discipline(): SecurityDiscipline
    {
        return $this->type->discipline();
    }
}
