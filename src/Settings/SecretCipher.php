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

/** Encrypts provider credentials at rest using the installation secret. */
final class SecretCipher
{
    private const PREFIX = 'v1:';

    public function __construct(private readonly ?string $secret = null)
    {
    }

    public function available(): bool
    {
        return null !== $this->secret && '' !== $this->secret && function_exists('sodium_crypto_secretbox');
    }

    public function encrypt(string $plain): ?string
    {
        if (!$this->available() || '' === $plain) {
            return '' === $plain ? '' : null;
        }

        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $key = hash('sha256', 'contao-security-suite.settings.v1|'.$this->secret, true);

        return self::PREFIX.base64_encode($nonce.sodium_crypto_secretbox($plain, $nonce, $key));
    }

    public function decrypt(string $stored): ?string
    {
        if ('' === $stored) {
            return '';
        }

        if (!$this->available() || !str_starts_with($stored, self::PREFIX)) {
            return null;
        }

        $decoded = base64_decode(substr($stored, strlen(self::PREFIX)), true);
        if (false === $decoded || strlen($decoded) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return null;
        }

        $nonce = substr($decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = substr($decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $key = hash('sha256', 'contao-security-suite.settings.v1|'.$this->secret, true);
        $plain = sodium_crypto_secretbox_open($ciphertext, $nonce, $key);

        return false === $plain ? null : $plain;
    }
}
