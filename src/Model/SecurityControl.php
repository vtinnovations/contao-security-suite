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

use Vtinnovations\ContaoSecuritySuite\Enum\ControlStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;

/**
 * State of an important security control in the configuration overview.
 *
 * `state` is the English short string (e.g. "Report-Only on 2 of 3 roots") kept
 * as a fallback; `stateKey` (+ up to two `stateArgs`) points at a translatable
 * message under MSC.securitySuite.controls.state so the backend renders it in
 * the active language. `targetModule` is the backend module linked for
 * configuration.
 */
final readonly class SecurityControl
{
    /**
     * @param list<int|string> $stateArgs sprintf arguments for the translated stateKey message
     */
    public function __construct(
        public string $id,
        public string $nameKey,
        public ControlStatus $status,
        public ?string $state = null,
        public ?int $score = null,
        public SecurityDiscipline $discipline = SecurityDiscipline::Audit,
        public ?string $targetModule = null,
        public ?string $stateKey = null,
        public array $stateArgs = [],
    ) {
    }
}
