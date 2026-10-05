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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/** One-time session-bound arithmetic challenge; no external service or user data is required. */
final class LocalChallengeProvider implements ChallengeProviderInterface
{
    private const SESSION_KEY = '_secsuite_login_challenge';
    private const LIFETIME = 600;

    public function __construct(private readonly SecuritySuiteSettings $settings)
    {
    }

    public function isConfigured(): bool
    {
        return true;
    }

    public function providerName(): string
    {
        return 'local';
    }

    public function begin(Request $request, string $purpose): ChallengePresentation
    {
        $left = random_int(2, 9);
        $right = random_int(2, 9);
        $id = bin2hex(random_bytes(16));
        $nonce = bin2hex(random_bytes(16));
        $session = $request->getSession();
        $session->set(self::SESSION_KEY, [
            'id' => $id,
            'purpose' => $purpose,
            'answer' => hash('sha256', $nonce.'|'.($left + $right)),
            'nonce' => $nonce,
            'source' => ClientIpResolver::canonicalise($request->getClientIp()),
            'expires' => time() + max(60, $this->settings->adaptiveChallengePassLifetimeMinutes() * 60),
        ]);

        return new ChallengePresentation($id, $left.' + '.$right.' = ?');
    }

    public function verify(Request $request, string $purpose): ChallengeVerification
    {
        if (!$request->hasSession()) {
            return ChallengeVerification::failed();
        }

        $stored = $request->getSession()->get(self::SESSION_KEY);
        $request->getSession()->remove(self::SESSION_KEY);

        if (!is_array($stored) || ($stored['purpose'] ?? null) !== $purpose || (int) ($stored['expires'] ?? 0) < time()) {
            return ChallengeVerification::failed();
        }

        $id = $request->request->get('_secsuite_challenge_id');
        $answer = $request->request->get('_secsuite_challenge_answer');
        $source = ClientIpResolver::canonicalise($request->getClientIp());

        if (!is_string($id) || !is_string($answer) || !hash_equals((string) ($stored['id'] ?? ''), $id)
            || ($stored['source'] ?? null) !== $source || !preg_match('/^\d{1,3}$/', trim($answer))) {
            return ChallengeVerification::failed();
        }

        $valid = hash_equals((string) ($stored['answer'] ?? ''), hash('sha256', (string) ($stored['nonce'] ?? '').'|'.(int) trim($answer)));

        if ($valid) {
            $request->getSession()->set('_secsuite_challenge_pass', [
                'purpose' => $purpose,
                'source' => $source,
                'expires' => time() + max(60, $this->settings->adaptiveChallengePassLifetimeMinutes() * 60),
                'nonce' => bin2hex(random_bytes(16)),
            ]);

            return ChallengeVerification::passed();
        }

        return ChallengeVerification::failed();
    }

    public function consumePass(Request $request, string $purpose): bool
    {
        if (!$request->hasSession()) {
            return false;
        }

        $pass = $request->getSession()->get('_secsuite_challenge_pass');
        if (!is_array($pass)) {
            return false;
        }

        $request->getSession()->remove('_secsuite_challenge_pass');

        return ($pass['purpose'] ?? null) === $purpose
            && (int) ($pass['expires'] ?? 0) >= time()
            && ($pass['source'] ?? null) === ClientIpResolver::canonicalise($request->getClientIp());
    }
}
