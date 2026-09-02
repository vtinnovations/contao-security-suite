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
            SettingType::Paths => $this->parsePaths($raw),
        };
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
            SettingType::Enum, SettingType::Text => (string) $value,
            SettingType::Paths => implode("\n", (array) $value),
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
            SettingType::Text => $stored,
            SettingType::Paths => array_values(array_filter(array_map('trim', preg_split('/\n/', $stored) ?: []), static fn (string $p): bool => '' !== $p)),
        };
    }

    /** A short, safe representation for the change log (never a secret; the store holds none). */
    public function loggable(mixed $value): string
    {
        return mb_substr($this->serialize($value), 0, 255);
    }
}
