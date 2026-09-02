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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One problem found in a compiled or stored CSP policy. `code` is a stable
 * identifier the UI and the Security Issues engine both key off; `messageKey`
 * resolves to a translated explanation.
 */
final readonly class CspValidationIssue
{
    public const INVALID_SYNTAX = 'invalid_syntax';
    public const EMPTY_POLICY = 'empty_policy';
    public const NO_DEFAULT_SRC = 'no_default_src';
    public const WILDCARD_SOURCE = 'wildcard_source';
    public const UNSAFE_EVAL = 'unsafe_eval';
    public const UNSAFE_INLINE_SCRIPT = 'unsafe_inline_script';
    public const UNSAFE_INLINE_STYLE = 'unsafe_inline_style';
    public const INLINE_STYLE_ATTR = 'inline_style_attr';
    public const INLINE_STYLE_ATTR_FALLBACK = 'inline_style_attr_fallback';
    public const LEVEL3_UNSUPPORTED = 'level3_unsupported';
    public const BROAD_FRAME_SRC = 'broad_frame_src';
    public const BROAD_SCRIPT_SRC = 'broad_script_src';
    public const CUSTOM_RULE_ERROR = 'custom_rule_error';
    public const PRESET_NEEDS_INPUT = 'preset_needs_input';

    public function __construct(
        public string $code,
        public Severity $severity,
        public ?string $directive = null,
        public ?string $detail = null,
        public bool $blocking = false,
    ) {
    }

    public function isBlocking(): bool
    {
        return $this->blocking;
    }
}
