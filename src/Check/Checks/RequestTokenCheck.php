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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Contao\CoreBundle\Csrf\ContaoCsrfTokenManager;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Verifies that Contao's request-token (CSRF) protection is wired up and can
 * issue a token.
 *
 * In the supported Contao versions this protection cannot be switched off
 * through configuration — it is inherent to Contao's request lifecycle — so
 * this check is primarily a regression guard: if the token manager is missing
 * or unusable, POST requests would go unprotected.
 */
final class RequestTokenCheck implements SecurityCheck
{
    private const WEIGHT = 10;

    public function __construct(
        private readonly ?ContaoCsrfTokenManager $tokenManager,
        private readonly string $tokenName,
    ) {
    }

    public function key(): string
    {
        return 'authentication.request_token';
    }

    public function category(): string
    {
        return CheckCategory::AUTHENTICATION;
    }

    public function run(): CheckResult
    {
        if (null === $this->tokenManager) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                self::WEIGHT,
                Severity::High,
                'Request-token protection is unavailable',
                'Contao\'s CSRF token manager is not available in the container. State-changing POST requests would not be protected against cross-site request forgery.',
                ['contao.csrf.token_manager service: missing'],
                'Contao CSRF configuration',
            );
        }

        $token = $this->tokenManager->getToken($this->tokenName)->getValue();

        if ('' === $token) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::AUTHENTICATION,
                self::WEIGHT,
                Severity::High,
                'Request-token protection is not issuing tokens',
                'The CSRF token manager is present but returned an empty token.',
                ['Token name: '.$this->tokenName],
                'Contao CSRF configuration',
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::AUTHENTICATION,
            self::WEIGHT,
            'Request-token (CSRF) protection is active',
            'Contao\'s request-token protection is wired up and issuing tokens for state-changing requests.',
            ['Token name: '.$this->tokenName],
        );
    }
}
