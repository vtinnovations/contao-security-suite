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
 * One block of a report. `kind` is either:
 *   - "metrics": `rows` is a list of [label, value] pairs;
 *   - "table":   `columns` is the header row and `rows` are list<list<scalar>>.
 *
 * Everything is pre-aggregated by {@see ReportBuilder} — the template and the
 * CSV exporter only render.
 */
final readonly class ReportSection
{
    /**
     * @param list<string>            $columns
     * @param list<array<int, mixed>> $rows
     */
    public function __construct(
        public string $key,
        public string $heading,
        public string $kind,
        public array $columns,
        public array $rows,
        public ?string $note = null,
    ) {
    }

    /**
     * @param list<array{0: string, 1: mixed}> $pairs
     */
    public static function metrics(string $key, string $heading, array $pairs, ?string $note = null): self
    {
        return new self($key, $heading, 'metrics', ['Metric', 'Value'], array_map(static fn (array $p): array => [$p[0], $p[1]], $pairs), $note);
    }

    /**
     * @param list<string>            $columns
     * @param list<array<int, mixed>> $rows
     */
    public static function table(string $key, string $heading, array $columns, array $rows, ?string $note = null): self
    {
        return new self($key, $heading, 'table', $columns, $rows, $note);
    }
}
