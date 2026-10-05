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

final readonly class ExternalActionResult
{
    public function __construct(
        public bool $success,
        public string $provider,
        public string $operation,
        public ?string $externalId = null,
        public string $message = '',
        public bool $retryable = false,
    ) {
    }

    public static function failed(string $provider, string $operation, string $message, bool $retryable = true): self
    {
        return new self(false, $provider, $operation, null, $message, $retryable);
    }
}
