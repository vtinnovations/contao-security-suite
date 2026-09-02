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
 * The headers actually seen on a live HTTP response for a website root, captured
 * during an audit scan or a manual audit. `available` is false when the response
 * could not be fetched (offline, dev host, redirect loop, TLS failure); the
 * screen then says "not observed" instead of implying the headers are absent.
 */
final readonly class ObservedHeaders
{
    /**
     * @param array<string, list<string>> $headers lower-cased header name => values
     */
    public function __construct(
        public bool $available,
        public string $url,
        public ?int $statusCode = null,
        public array $headers = [],
        public ?string $error = null,
        public ?string $finalUrl = null,
    ) {
    }

    public static function unavailable(string $url, string $error): self
    {
        return new self(false, $url, null, [], $error);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'available' => $this->available,
            'url' => $this->url,
            'statusCode' => $this->statusCode,
            'headers' => $this->headers,
            'error' => $this->error,
            'finalUrl' => $this->finalUrl,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        /** @var array<string, list<string>> $headers */
        $headers = [];

        foreach ((array) ($data['headers'] ?? []) as $name => $values) {
            $headers[strtolower((string) $name)] = array_values(array_map('strval', (array) $values));
        }

        return new self(
            available: (bool) ($data['available'] ?? false),
            url: (string) ($data['url'] ?? ''),
            statusCode: isset($data['statusCode']) ? (int) $data['statusCode'] : null,
            headers: $headers,
            error: isset($data['error']) ? (string) $data['error'] : null,
            finalUrl: isset($data['finalUrl']) ? (string) $data['finalUrl'] : null,
        );
    }

    public function has(string $header): bool
    {
        return isset($this->headers[strtolower($header)]);
    }

    /**
     * @return list<string>
     */
    public function values(string $header): array
    {
        return $this->headers[strtolower($header)] ?? [];
    }

    public function first(string $header): ?string
    {
        return $this->values($header)[0] ?? null;
    }

    public function count(string $header): int
    {
        return \count($this->values($header));
    }
}
