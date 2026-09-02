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
 * The application-level security headers the Security Suite is configured to
 * send for one website root. A null field means "do not manage this header" —
 * whatever the server / proxy sends is left alone. HSTS and CSP are deliberately
 * not represented here (Contao owns them).
 */
final readonly class AppHeaderPolicy
{
    /**
     * @param array<string, string> $permissionsPolicy feature => allowlist token, e.g. "camera" => "()"
     * @param array<string, string> $customHeaders     verbatim extra headers, name => value
     */
    public function __construct(
        public bool $contentTypeOptions = true,
        public ?string $referrerPolicy = 'strict-origin-when-cross-origin',
        public ?string $frameOptions = 'SAMEORIGIN',
        public array $permissionsPolicy = [],
        public ?string $crossOriginOpenerPolicy = null,
        public ?string $crossOriginResourcePolicy = null,
        public ?string $crossOriginEmbedderPolicy = null,
        public array $customHeaders = [],
    ) {
    }

    public static function empty(): self
    {
        return new self(false, null, null, [], null, null, null, []);
    }

    /**
     * The concrete header name => value map this policy would inject. Only
     * headers the policy actually manages appear.
     *
     * @return array<string, string>
     */
    public function compile(): array
    {
        $headers = [];

        if ($this->contentTypeOptions) {
            $headers['X-Content-Type-Options'] = 'nosniff';
        }

        if (null !== $this->referrerPolicy && '' !== $this->referrerPolicy) {
            $headers['Referrer-Policy'] = $this->referrerPolicy;
        }

        if (null !== $this->frameOptions && '' !== $this->frameOptions) {
            $headers['X-Frame-Options'] = strtoupper($this->frameOptions);
        }

        $permissions = $this->compilePermissionsPolicy();
        if ('' !== $permissions) {
            $headers['Permissions-Policy'] = $permissions;
        }

        foreach ([
            'Cross-Origin-Opener-Policy' => $this->crossOriginOpenerPolicy,
            'Cross-Origin-Resource-Policy' => $this->crossOriginResourcePolicy,
            'Cross-Origin-Embedder-Policy' => $this->crossOriginEmbedderPolicy,
        ] as $name => $value) {
            if (null !== $value && '' !== $value) {
                $headers[$name] = $value;
            }
        }

        foreach ($this->customHeaders as $name => $value) {
            $name = trim($name);
            if ('' !== $name && '' !== trim($value)) {
                $headers[$name] = trim($value);
            }
        }

        return $headers;
    }

    public function compilePermissionsPolicy(): string
    {
        $parts = [];

        foreach ($this->permissionsPolicy as $feature => $allowlist) {
            $feature = trim((string) $feature);
            $allowlist = trim((string) $allowlist);

            if ('' === $feature || '' === $allowlist) {
                continue;
            }

            $parts[] = $feature.'='.$allowlist;
        }

        sort($parts);

        return implode(', ', $parts);
    }

    public function managesAnything(): bool
    {
        return [] !== $this->compile();
    }
}
