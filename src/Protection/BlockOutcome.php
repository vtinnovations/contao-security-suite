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

/**
 * The result of creating or refreshing a block: the resulting record and
 * whether it was newly inserted (as opposed to an existing active block being
 * extended). `created` gates the "one event per block" rule (#36).
 */
final readonly class BlockOutcome
{
    public function __construct(
        public IpBlockRecord $record,
        public bool $created,
    ) {
    }
}
