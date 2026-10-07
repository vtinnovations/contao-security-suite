<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class DistributedAttackCampaign
{
    public function __construct(
        public string $type,
        public string $dimension,
        public string $targetCategory,
        public int $attempts,
        public int $distinctSources,
        public int $distinctTargets,
        public int $distinctNetworks,
        public int $firstSeen,
        public int $lastSeen,
        public string $response,
    ) {
    }
}
