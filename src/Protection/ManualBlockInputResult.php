<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ManualBlockInputResult
{
    /**
     * @param list<string> $targets
     * @param list<array{number:int,value:string}> $invalidLines
     */
    public function __construct(
        public array $targets,
        public array $invalidLines,
        public int $duplicateCount = 0,
    ) {
    }

    public function isValid(): bool
    {
        return [] === $this->invalidLines && [] !== $this->targets;
    }
}
