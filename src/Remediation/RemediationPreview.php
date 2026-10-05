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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;

/**
 * Everything the finding-detail / Fix-all preview needs to show for one
 * remediable finding before the administrator commits: what is wrong now, what
 * the Suite will change, why it improves security, the compatibility impact and
 * whether it can be rolled back.
 *
 * For {@see RemediationClass::Assisted} / {@see RemediationClass::Manual} there
 * is no automatic change — `assistUrl` and `instructions` carry the shortest
 * path to a manual resolution instead.
 */
final readonly class RemediationPreview
{
    /**
     * @param list<string> $changes      concrete changes the Suite will make (safe summaries, never secrets)
     * @param list<string> $instructions concrete steps (assisted / manual, or an automatic fix that cannot run right now)
     */
    public function __construct(
        public RemediationClass $class,
        public string $currentState,
        public string $proposedState,
        public string $whyItHelps,
        public string $compatibilityImpact,
        public bool $rollbackAvailable,
        public array $changes = [],
        public ?string $assistUrl = null,
        public ?string $assistLabelKey = null,
        public array $instructions = [],
        public ?string $instructionKey = null,
        /** How the Suite will prove the fix worked (shown before applying). */
        public ?string $verification = null,
        /** Why the Suite cannot do this itself (assisted / manual only). */
        public ?string $manualReason = null,
        /** @var list<array{label: string, url: string}> */
        public array $links = [],
    ) {
    }
}
