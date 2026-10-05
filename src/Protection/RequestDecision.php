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

final readonly class RequestDecision
{
    private function __construct(public string $action, public string $reason, public int $riskScore, public int $retryAfter = 0, public int $status = 0, public array $metadata = []) {}

    public static function allow(): self { return new self('allow', 'none', 0); }
    public static function observe(string $reason, int $score, array $metadata = []): self { return new self('observe', $reason, $score, 0, 0, $metadata); }
    public static function throttle(string $reason, int $score, int $retryAfter, array $metadata = []): self { return new self('throttle', $reason, $score, max(1, $retryAfter), 429, $metadata); }
    public static function reject(string $reason, int $score, int $status = 404, array $metadata = []): self { return new self('reject', $reason, $score, 0, $status, $metadata); }
    public function isAllowed(): bool { return 'allow' === $this->action || 'observe' === $this->action; }
}
