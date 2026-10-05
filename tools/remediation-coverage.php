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

$root = \dirname(__DIR__);
require $root.'/vendor/autoload.php';

use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;

/*
 * Prints the remediation coverage of every registered security check: the explicit classification,
 * the handler that backs an automatic one and whether concrete guidance exists for the rest.
 *
 *   php tools/remediation-coverage.php
 *
 * The same invariants are asserted by tests/Remediation/RemediationCoverageTest.php.
 */
$catalog = new RemediationCatalog();
$guidance = '';

foreach (glob($root.'/src/Remediation/Guidance/*.php') ?: [] as $file) {
    $guidance .= (string) file_get_contents($file);
}

$handlers = [];

foreach (glob($root.'/src/Remediation/Handler/*Handler.php') ?: [] as $file) {
    $source = (string) file_get_contents($file);
    preg_match_all("/'([a-z0-9_.]+)' === \\\$finding->checkKey/", $source, $m);

    foreach ($m[1] as $key) {
        $handlers[$key] = basename($file, '.php');
    }
}

$counts = [];
$rows = [];

foreach ($catalog->all() as $key => $class) {
    $counts[$class->value] = ($counts[$class->value] ?? 0) + 1;
    $backing = $class->isAutomatic()
        ? ($handlers[$key] ?? '!! NO HANDLER')
        : (\in_array($class->value, ['assisted', 'manual'], true) ? (str_contains($guidance, "'".$key."'") ? 'guidance' : '!! NO GUIDANCE') : '-');
    $rows[] = [$key, $class->value, $backing];
}

foreach ($rows as [$key, $class, $backing]) {
    printf("%-36s %-13s %s\n", $key, $class, $backing);
}

printf(
    "\ntotal=%d auto_safe=%d auto_confirm=%d assisted=%d manual=%d none=%d\n",
    array_sum($counts),
    $counts['auto_safe'] ?? 0,
    $counts['auto_confirm'] ?? 0,
    $counts['assisted'] ?? 0,
    $counts['manual'] ?? 0,
    $counts['none'] ?? 0,
);

exit(array_filter($rows, static fn (array $r): bool => str_starts_with($r[2], '!!')) ? 1 : 0);
