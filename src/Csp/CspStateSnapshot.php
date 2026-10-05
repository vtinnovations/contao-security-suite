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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRecord;

/**
 * "What this root looked like before a remediation changed it": the native `tl_page` CSP fields
 * plus the Security Suite editor configuration, as a plain array a remediation can store and
 * feed back to {@see CspApplicator::revertTo()}.
 */
final class CspStateSnapshot
{
    /**
     * @return array<string, mixed>
     */
    public static function capture(SiteRoot $root, CspConfigRecord $config): array
    {
        return [
            'pageId' => $root->id,
            'native' => $root->nativeState(),
            'managed' => $config->managed,
            'request' => [
                'presets' => $config->presets,
                'customRules' => $config->customRules,
                'includeBaseline' => $config->includeBaseline,
                'allowUnsafeInlineScript' => $config->allowUnsafeInlineScript,
                'allowUnsafeInlineStyle' => $config->allowUnsafeInlineStyle,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $snapshot
     */
    public static function revert(CspApplicator $applicator, array $snapshot, string $actor): void
    {
        $native = $snapshot['native'] ?? null;
        $request = $snapshot['request'] ?? null;

        if (!isset($snapshot['pageId']) || !\is_array($native) || !\is_array($request)) {
            throw new \RuntimeException('No previous CSP state was recorded.');
        }

        $applicator->revertTo(
            (int) $snapshot['pageId'],
            [
                'enableCsp' => (bool) ($native['enableCsp'] ?? false),
                'csp' => (string) ($native['csp'] ?? ''),
                'cspReportOnly' => (bool) ($native['cspReportOnly'] ?? false),
                'cspReportLog' => (bool) ($native['cspReportLog'] ?? false),
            ],
            new CspBuildRequest(
                selectedPresets: array_values(array_filter((array) ($request['presets'] ?? []), 'is_array')),
                customRules: isset($request['customRules']) && '' !== $request['customRules'] ? (string) $request['customRules'] : null,
                includeBaseline: (bool) ($request['includeBaseline'] ?? true),
                allowUnsafeInlineScript: (bool) ($request['allowUnsafeInlineScript'] ?? false),
                allowUnsafeInlineStyle: (bool) ($request['allowUnsafeInlineStyle'] ?? false),
            ),
            (bool) ($snapshot['managed'] ?? false),
            $actor,
        );
    }

    /**
     * Sources present in the stored policy but absent from the replacement — what the administrator
     * would lose (and may need to re-add as a custom rule). Plain token comparison per directive.
     *
     * @return list<string> "directive: source"
     */
    public static function removedSources(string $stored, string $replacement): array
    {
        $parse = static function (string $policy): array {
            $out = [];

            foreach (explode(';', $policy) as $part) {
                $tokens = preg_split('/\s+/', trim($part)) ?: [];
                $name = strtolower((string) array_shift($tokens));

                if ('' !== $name) {
                    $out[$name] = array_map('strtolower', array_filter($tokens, static fn (string $t): bool => '' !== $t));
                }
            }

            return $out;
        };

        $old = $parse($stored);
        $new = $parse($replacement);
        $removed = [];

        foreach ($old as $directive => $sources) {
            foreach ($sources as $source) {
                if (!\in_array($source, $new[$directive] ?? [], true)) {
                    $removed[] = $directive.': '.$source;
                }
            }
        }

        return $removed;
    }
}
