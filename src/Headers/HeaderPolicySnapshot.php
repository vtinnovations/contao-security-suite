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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

/**
 * Serialises an {@see AppHeaderPolicy} (plus the managed flag and preset) to and from a plain
 * array, so a remediation can record "what this root looked like before" and restore it exactly.
 */
final class HeaderPolicySnapshot
{
    /**
     * @return array{managed: bool, preset: string, policy: array<string, mixed>}
     */
    public static function capture(HeaderConfigRecord $record): array
    {
        return [
            'managed' => $record->managed,
            'preset' => $record->preset,
            'policy' => self::policyToArray($record->policy),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function policyToArray(AppHeaderPolicy $policy): array
    {
        return [
            'contentTypeOptions' => $policy->contentTypeOptions,
            'referrerPolicy' => $policy->referrerPolicy,
            'frameOptions' => $policy->frameOptions,
            'permissionsPolicy' => $policy->permissionsPolicy,
            'crossOriginOpenerPolicy' => $policy->crossOriginOpenerPolicy,
            'crossOriginResourcePolicy' => $policy->crossOriginResourcePolicy,
            'crossOriginEmbedderPolicy' => $policy->crossOriginEmbedderPolicy,
            'customHeaders' => $policy->customHeaders,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function policyFromArray(array $data): AppHeaderPolicy
    {
        return new AppHeaderPolicy(
            contentTypeOptions: (bool) ($data['contentTypeOptions'] ?? true),
            referrerPolicy: self::nullableString($data['referrerPolicy'] ?? null),
            frameOptions: self::nullableString($data['frameOptions'] ?? null),
            permissionsPolicy: array_map('strval', (array) ($data['permissionsPolicy'] ?? [])),
            crossOriginOpenerPolicy: self::nullableString($data['crossOriginOpenerPolicy'] ?? null),
            crossOriginResourcePolicy: self::nullableString($data['crossOriginResourcePolicy'] ?? null),
            crossOriginEmbedderPolicy: self::nullableString($data['crossOriginEmbedderPolicy'] ?? null),
            customHeaders: array_map('strval', (array) ($data['customHeaders'] ?? [])),
        );
    }

    private static function nullableString(mixed $value): ?string
    {
        $value = null !== $value ? trim((string) $value) : '';

        return '' === $value ? null : $value;
    }
}
