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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

/**
 * Minimal, formula-injection-safe CSV line writer.
 *
 * A cell that begins with =, +, -, @, a tab or a carriage return gets a leading
 * apostrophe so a spreadsheet cannot interpret it as a formula. Control
 * characters that spreadsheets treat as row/cell breaks are stripped. Quotes
 * are doubled and every field is quoted.
 */
final class CsvWriter
{
    /**
     * @param list<int|string|float|bool|null> $cells
     */
    public function line(array $cells): string
    {
        $escaped = array_map(function ($cell): string {
            $value = $this->neutralise((string) (\is_bool($cell) ? ($cell ? 'yes' : 'no') : ($cell ?? '')));

            return '"'.str_replace('"', '""', $value).'"';
        }, $cells);

        return implode(',', $escaped)."\r\n";
    }

    public function neutralise(string $value): string
    {
        $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $value) ?? '';

        if ('' !== $value && \in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            return "'".$value;
        }

        return $value;
    }
}
