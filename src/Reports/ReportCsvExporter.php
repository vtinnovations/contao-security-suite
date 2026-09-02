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
 * Renders a {@see ReportView} as CSV. Every cell goes through
 * {@see CsvWriter::neutralise()} so a spreadsheet can never interpret it as a
 * formula. No secrets are ever in a report (the builder redacts / masks
 * according to the privacy settings before this point).
 */
final class ReportCsvExporter
{
    public function __construct(private readonly CsvWriter $writer)
    {
    }

    public function filename(ReportView $view): string
    {
        return 'security-'.$view->type->value.'-'.$view->generatedAt->format('Ymd-His').'.csv';
    }

    /**
     * @return iterable<string>
     */
    public function lines(ReportView $view): iterable
    {
        yield $this->writer->line(['Contao Security Suite — '.$view->title]);
        yield $this->writer->line(['Organisation', $view->organisation !== '' ? $view->organisation : 'not set']);
        yield $this->writer->line(['Report mode', $view->mode]);
        yield $this->writer->line(['Period', $view->period->label(), $view->period->from->format('Y-m-d'), $view->period->to->format('Y-m-d')]);
        yield $this->writer->line(['Generated', $view->generatedAt->format(\DateTimeInterface::ATOM)]);

        foreach ($view->sections as $section) {
            yield "\r\n";
            yield $this->writer->line([$section->heading]);
            yield $this->writer->line($section->columns);

            foreach ($section->rows as $row) {
                yield $this->writer->line(array_values($row));
            }

            if (null !== $section->note && [] === $section->rows) {
                yield $this->writer->line([$section->note]);
            }
        }

        if ([] !== $view->compliance) {
            yield "\r\n";
            yield $this->writer->line(['Security evidence relevant to external frameworks (not a compliance assertion)']);
            yield $this->writer->line(['Framework', 'Reference', 'Evidence in this report']);

            foreach ($view->compliance as $entry) {
                yield $this->writer->line([$entry['framework'], $entry['reference'], $entry['evidence']]);
            }
        }
    }
}
