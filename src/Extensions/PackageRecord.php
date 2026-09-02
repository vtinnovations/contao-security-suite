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

namespace Vtinnovations\ContaoSecuritySuite\Extensions;

/**
 * One installed Composer package, read from the local Composer metadata
 * (vendor/composer/installed.json + installed.php). No network, no invented
 * "latest version".
 */
final readonly class PackageRecord
{
    public function __construct(
        public string $name,
        public string $version,
        public string $type,
        public string $description,
        public ?string $homepage,
        public bool $direct,
        public bool $dev,
        public bool $abandoned,
        public ?string $replacement,
        public bool $contaoExtension,
    ) {
    }

    public function vendor(): string
    {
        return explode('/', $this->name)[0];
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'name' => $this->name, 'version' => $this->version, 'type' => $this->type,
            'description' => $this->description, 'homepage' => $this->homepage,
            'direct' => $this->direct, 'dev' => $this->dev,
            'abandoned' => $this->abandoned, 'replacement' => $this->replacement,
            'contaoExtension' => $this->contaoExtension,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            name: (string) ($data['name'] ?? ''),
            version: (string) ($data['version'] ?? ''),
            type: (string) ($data['type'] ?? 'library'),
            description: (string) ($data['description'] ?? ''),
            homepage: isset($data['homepage']) ? (string) $data['homepage'] : null,
            direct: (bool) ($data['direct'] ?? false),
            dev: (bool) ($data['dev'] ?? false),
            abandoned: (bool) ($data['abandoned'] ?? false),
            replacement: isset($data['replacement']) ? (string) $data['replacement'] : null,
            contaoExtension: (bool) ($data['contaoExtension'] ?? false),
        );
    }
}
