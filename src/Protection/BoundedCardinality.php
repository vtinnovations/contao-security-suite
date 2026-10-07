<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

/** Fixed-size bitmap used for short-lived distinct-source/target estimates. */
final class BoundedCardinality
{
    public const BYTES = 256;
    public const HEX_LENGTH = self::BYTES * 2;

    public static function empty(): string
    {
        return str_repeat('0', self::HEX_LENGTH);
    }

    public static function add(?string $bitmap, string $value): string
    {
        $bitmap = self::normalise($bitmap);
        $index = hexdec(substr(hash('sha256', $value), 0, 4)) % (self::BYTES * 8);
        $bytes = hex2bin($bitmap) ?: str_repeat("\0", self::BYTES);
        $byte = intdiv($index, 8);
        $mask = 1 << ($index % 8);
        $bytes[$byte] = chr(ord($bytes[$byte]) | $mask);

        return bin2hex($bytes);
    }

    public static function count(?string $bitmap): int
    {
        $bytes = hex2bin(self::normalise($bitmap)) ?: '';
        $count = 0;

        for ($i = 0, $length = strlen($bytes); $i < $length; ++$i) {
            $byte = ord($bytes[$i]);

            while (0 !== $byte) {
                $byte &= $byte - 1;
                ++$count;
            }
        }

        return $count;
    }

    private static function normalise(?string $bitmap): string
    {
        return null !== $bitmap && preg_match('/^[0-9a-f]{'.self::HEX_LENGTH.'}$/i', $bitmap)
            ? strtolower($bitmap)
            : self::empty();
    }
}
