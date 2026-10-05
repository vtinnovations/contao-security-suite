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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

/**
 * The declaration of one setting: its group, type, coded default, validation
 * bounds and whether a change to it is security-relevant (and therefore logged
 * to the change history and recorded as a security event).
 */
final readonly class SettingDefinition
{
    /**
     * @param list<string>|null $options allowed values for an Enum setting
     */
    public function __construct(
        public string $key,
        public string $group,
        public SettingType $type,
        public bool|int|string|array $default,
        public bool $securityRelevant = false,
        public ?int $min = null,
        public ?int $max = null,
        public ?array $options = null,
    ) {
    }

    /**
     * Parse a raw request value into the setting's typed form, or return null
     * when it is invalid.
     */
    public function parse(mixed $raw): mixed
    {
        return match ($this->type) {
            SettingType::Bool => \is_string($raw)
                ? \in_array(strtolower($raw), ['1', 'true', 'on', 'yes'], true)
                : (bool) $raw,
            SettingType::Int => $this->parseInt($raw),
            SettingType::Enum => \is_string($raw) && \in_array($raw, $this->options ?? [], true) ? $raw : null,
            SettingType::Text => \is_string($raw) ? mb_substr(trim($raw), 0, 255) : null,
            SettingType::Secret => \is_string($raw) ? mb_substr(trim($raw), 0, 512) : null,
            SettingType::Paths => $this->parsePaths($raw),
            SettingType::IpList => $this->parseIpList($raw),
        };
    }

    /**
     * Strict: the whole value is rejected if ANY line is not an exact IPv4/IPv6
     * address or a valid CIDR range. Deduplicated, capped, order preserved.
     *
     * @return list<string>|null
     */
    private function parseIpList(mixed $raw): ?array
    {
        if (\is_array($raw)) {
            $lines = $raw;
        } elseif (\is_string($raw)) {
            $lines = preg_split('/[\r\n,]+/', $raw) ?: [];
        } else {
            return null;
        }

        $out = [];

        foreach ($lines as $line) {
            $line = trim((string) $line);

            if ('' === $line) {
                continue;
            }

            if (!self::isValidIpOrCidr($line)) {
                return null;
            }

            $out[] = $line;

            if (\count($out) >= 200) {
                break;
            }
        }

        return array_values(array_unique($out));
    }

    /** Public helper: an exact IPv4/IPv6 address, or an IPv4/IPv6 CIDR range. */
    public static function isValidIpOrCidr(string $value): bool
    {
        if (false !== filter_var($value, FILTER_VALIDATE_IP)) {
            return true;
        }

        if (!str_contains($value, '/')) {
            return false;
        }

        [$addr, $prefix] = explode('/', $value, 2);

        if (!ctype_digit($prefix)) {
            return false;
        }

        $prefix = (int) $prefix;

        if (false !== filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $prefix >= 0 && $prefix <= 32;
        }

        if (false !== filter_var($addr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return $prefix >= 0 && $prefix <= 128;
        }

        return false;
    }

    private function parseInt(mixed $raw): ?int
    {
        if (!is_numeric($raw)) {
            return null;
        }

        $value = (int) $raw;

        if (null !== $this->min && $value < $this->min) {
            return null;
        }

        if (null !== $this->max && $value > $this->max) {
            return null;
        }

        return $value;
    }

    /**
     * @return list<string>|null
     */
    private function parsePaths(mixed $raw): ?array
    {
        if (\is_array($raw)) {
            $lines = $raw;
        } elseif (\is_string($raw)) {
            $lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];
        } else {
            return null;
        }

        $out = [];

        foreach ($lines as $line) {
            $line = trim((string) $line);

            if ('' !== $line) {
                $out[] = mb_substr($line, 0, 255);
            }

            if (\count($out) >= 40) {
                break;
            }
        }

        return array_values(array_unique($out));
    }

    /**
     * Serialise a typed value for storage.
     */
    public function serialize(mixed $value): string
    {
        return match ($this->type) {
            SettingType::Bool => $value ? '1' : '0',
            SettingType::Int => (string) (int) $value,
            SettingType::Enum, SettingType::Text, SettingType::Secret => (string) $value,
            SettingType::Paths, SettingType::IpList => implode("\n", (array) $value),
        };
    }

    /**
     * Restore a typed value from its stored string.
     */
    public function deserialize(string $stored): mixed
    {
        return match ($this->type) {
            SettingType::Bool => '1' === $stored,
            SettingType::Int => (int) $stored,
            SettingType::Enum => \in_array($stored, $this->options ?? [], true) ? $stored : $this->default,
            SettingType::Text, SettingType::Secret => $stored,
            SettingType::Paths, SettingType::IpList => array_values(array_filter(array_map('trim', preg_split('/\n/', $stored) ?: []), static fn (string $p): bool => '' !== $p)),
        };
    }

    /** A short, safe representation for the change log (never a secret; the store holds none). */
    public function loggable(mixed $value): string
    {
        if (SettingType::Secret === $this->type) {
            return '' === trim((string) $value) ? '[not configured]' : '[configured]';
        }

        return mb_substr($this->serialize($value), 0, 255);
    }
}
