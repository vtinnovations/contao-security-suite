<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class DistributedAttackAssessment
{
    public function __construct(
        public string $type,
        public string $severity,
        public string $dimension,
        public string $response,
        public int $attempts,
        public int $distinctSources,
        public int $distinctTargets,
        public int $distinctNetworks,
        public int $windowSeconds,
        public bool $newEscalation = false,
    ) {
    }

    public function isActive(): bool
    {
        return 'none' !== $this->type;
    }
}
