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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalActionResult;
use Vtinnovations\ContaoSecuritySuite\Protection\NullExternalEnforcementProvider;
use Vtinnovations\ContaoSecuritySuite\Protection\ProbeSignatureCatalog;
use Vtinnovations\ContaoSecuritySuite\Protection\SensitivePathHardeningService;
use Vtinnovations\ContaoSecuritySuite\Settings\SecretCipher;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class StageFourArchitectureTest extends TestCase
{
    public function testApplicationOnlyModeHasNoExternalProviderAndHardeningReusesProbeCatalogue(): void
    {
        $settings = SettingsFactory::create(SqliteDatabase::create());
        $settings->update([SettingSchema::HARDENING_SENSITIVE_PATHS => '1', '__group_hardening' => '1'], 'test');
        $hardening = new SensitivePathHardeningService(new ProbeSignatureCatalog(), $settings);

        self::assertTrue($hardening->matches('/.env'));
        self::assertTrue($hardening->matches('/.git/config'));
        self::assertFalse($hardening->matches('/products/not-found'));
        self::assertStringContainsString('Require all denied', $hardening->apacheSnippet());
        self::assertStringContainsString('return 404', $hardening->nginxSnippet());
        self::assertStringContainsString('reaches Contao/PHP', $hardening->limitation());

        $provider = new NullExternalEnforcementProvider();
        self::assertFalse($provider->isConfigured());
        self::assertFalse($provider->supportsBlock());
        self::assertFalse($provider->testConnection()->success);
    }

    public function testProviderResultAndSecretCipherNeverRequirePlaintextConfiguration(): void
    {
        $cipher = new SecretCipher('stage-four-test-secret');
        $sealed = $cipher->encrypt('token-value');
        self::assertNotSame('token-value', $sealed);
        self::assertSame('token-value', $cipher->decrypt($sealed));
        self::assertNull($cipher->decrypt('not-a-secretbox-value'));

        $failed = ExternalActionResult::failed('cloudflare', 'block', 'provider unavailable');
        self::assertFalse($failed->success);
        self::assertSame('cloudflare', $failed->provider);
        self::assertNull($failed->externalId);
    }
}
