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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use PHPUnit\Framework\TestCase;

/**
 * Active Protection Stage 1 — the wiring, security and translation contract.
 */
final class ProtectionUxTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    private function file(string $relative): string
    {
        return (string) file_get_contents(self::ROOT.'/'.$relative);
    }

    /**
     * @return array<string, mixed>
     */
    private function lang(string $locale): array
    {
        $GLOBALS['TL_LANG'] = [];
        require self::ROOT.'/contao/languages/'.$locale.'/default.php';
        $lang = $GLOBALS['TL_LANG'];
        unset($GLOBALS['TL_LANG']);

        return $lang;
    }

    private function dig(array $tree, string $path): mixed
    {
        foreach (explode('.', $path) as $segment) {
            if (!\is_array($tree) || !\array_key_exists($segment, $tree)) {
                return null;
            }
            $tree = $tree[$segment];
        }

        return $tree;
    }

    /**
     * @param array<string, mixed> $tree
     *
     * @return list<string>
     */
    private function flattenKeys(array $tree, string $prefix = ''): array
    {
        $keys = [];

        foreach ($tree as $k => $v) {
            $key = '' === $prefix ? (string) $k : $prefix.'.'.$k;
            $keys = \is_array($v) ? [...$keys, ...$this->flattenKeys($v, $key)] : [...$keys, $key];
        }

        return $keys;
    }

    public function testProtectionNeverThrottlesWithSleep(): void
    {
        foreach (glob(self::ROOT.'/src/Protection/*.php') ?: [] as $path) {
            $src = (string) file_get_contents($path);
            self::assertDoesNotMatchRegularExpression('/(?<![\w>])(?:usleep|sleep)\s*\(/', $src, basename($path).' must not throttle with sleep() (#8)');
        }

        $listener = $this->file('src/EventListener/BackendLoginProtectionListener.php');
        self::assertDoesNotMatchRegularExpression('/(?<![\w>])(?:usleep|sleep)\s*\(/', $listener);
        self::assertStringContainsString('HTTP_TOO_MANY_REQUESTS', $listener);
        self::assertStringContainsString("'Retry-After'", $listener);
    }

    public function testTheInterceptionPointMatchesContaosOwnAuthenticator(): void
    {
        $listener = $this->file('src/EventListener/BackendLoginProtectionListener.php');

        // Exactly ContaoLoginAuthenticator::supports(): POST + FORM_SUBMIT matching tl_login.
        self::assertStringContainsString("isMethod('POST')", $listener);
        self::assertStringContainsString('FORM_SUBMIT', $listener);
        self::assertStringContainsString('/^tl_login(_\d+)?$/', $listener);
        self::assertStringContainsString('isBackendRequest', $listener);

        // Registered before the Symfony firewall (priority 8) and after BackendLoginListener (0).
        $services = $this->file('src/Resources/config/services.yaml');
        self::assertMatchesRegularExpression('/onKernelRequest,\s*priority:\s*9\b/', $services);
        self::assertMatchesRegularExpression('/onLoginFailure,\s*priority:\s*-16\b/', $services);
    }

    public function testEveryProtectionActionRouteIsPostOnlyAndGuarded(): void
    {
        $routes = $this->file('src/Resources/config/routes.yaml');
        self::assertStringContainsString('contao_security_suite_protection_action', $routes);
        self::assertMatchesRegularExpression('/protection_action.*?methods:\s*\[POST\]/s', $routes);
        self::assertStringContainsString("action: 'block|block-current|unblock|trust|untrust|attack-mode|backend-lockdown", $routes);

        $ctrl = $this->file('src/Controller/Backend/ProtectionController.php');
        self::assertStringContainsString('isTokenValid', $ctrl);
        self::assertStringContainsString('$this->entitlement->isPro()', $ctrl);
        self::assertStringContainsString('USER_CAN_ACCESS_MODULE', $ctrl);
        self::assertStringContainsString('ManualBlockInputParser', $ctrl);
        self::assertStringNotContainsString('confirm_network', $ctrl, 'CIDR is determined from each submitted line');

        $twig = $this->file('contao/templates/security_suite/_protection.html.twig');
        self::assertStringContainsString('<textarea', $twig);
        self::assertStringNotContainsString('name="confirm_network"', $twig);
        self::assertStringContainsString('confirm_self_block', $twig);
    }

    public function testProtectionIsPurelyApplicationLevelInItsWording(): void
    {
        $en = $this->lang('en')['MSC']['securitySuite']['protection'];
        $haystack = strtolower(json_encode($en));

        self::assertStringContainsString('application-level', $haystack);
        self::assertStringNotContainsString('iptables', $haystack);
        self::assertStringNotContainsString('nftables', $haystack);
        self::assertStringNotContainsString('fail2ban', $haystack);
        self::assertStringNotContainsString('cloudflare', $haystack);
    }

    public function testTheGeneric429MessageExistsInBothLocalesAndRevealsNothing(): void
    {
        foreach (['en' => 'Too many login attempts. Please try again later.', 'de' => 'Zu viele Anmeldeversuche. Bitte versuchen Sie es später erneut.'] as $locale => $expected) {
            $msg = $this->dig($this->lang($locale), 'MSC.securitySuite.protection.tooManyAttempts');
            self::assertSame($expected, $msg);
            self::assertStringNotContainsStringIgnoringCase('threshold', (string) $msg);
            self::assertStringNotContainsStringIgnoringCase('admin', (string) $msg);
        }
    }

    public function testTheProtectionBlockHasIdenticalKeysInBothLocales(): void
    {
        $en = $this->flattenKeys($this->dig($this->lang('en'), 'MSC.securitySuite.protection'));
        $de = $this->flattenKeys($this->dig($this->lang('de'), 'MSC.securitySuite.protection'));

        sort($en);
        sort($de);
        self::assertSame($en, $de, 'the German backend must not fall through to an English protection label');
        self::assertNotEmpty($en);
    }

    public function testCurrentSourceDiagnosticUsesTheCanonicalResolutionAndUnblockDialogCanBeReused(): void
    {
        $resolver = $this->file('src/Protection/ClientIpResolver.php');
        $overview = $this->file('src/Protection/ProtectionOverview.php');
        $stageTwo = $this->file('src/Protection/StageTwoRequestProtection.php');
        $backend = $this->file('src/EventListener/BackendLoginProtectionListener.php');
        $twig = $this->file('contao/templates/security_suite/_protection.html.twig');
        $js = $this->file('public/js/security-suite.js');

        self::assertStringContainsString('resolveDetails', $resolver);
        self::assertStringContainsString('resolveDetails($request)', $overview);
        self::assertStringContainsString('resolve($request)', $stageTwo);
        self::assertStringContainsString('resolve($request)', $backend);
        self::assertStringContainsString('diagEnforcement', $twig);
        self::assertStringContainsString('dg.enforcementIp', $twig);
        self::assertStringContainsString("action: 'block-current'", $twig);
        self::assertStringContainsString('inspect($request)', $overview);
        self::assertStringContainsString('newConfirm.disabled = false', $js);
        self::assertStringContainsString("action: 'unblock'", $twig);
        self::assertStringContainsString('name="REQUEST_TOKEN"', $twig);
    }

    public function testTheNewProtectionSettingsExistInBothLocalesAndAreConsumed(): void
    {
        $keys = [
            'protection_enabled', 'protection_auto_block_enabled', 'protection_window_minutes',
            'protection_ip_threshold', 'protection_ip_user_threshold', 'protection_spray_threshold',
            'protection_block_first_minutes', 'protection_block_repeat_minutes', 'protection_block_severe_minutes',
            'protection_trusted_sources', 'protection_attack_mode', 'protection_attack_mode_factor',
        ];

        foreach (['en', 'de'] as $locale) {
            $fields = $this->dig($this->lang($locale), 'MSC.securitySuite.settingsPage.field');
            foreach ($keys as $key) {
                self::assertArrayHasKey($key, $fields, "$locale: $key");
                self::assertNotSame('', trim((string) ($fields[$key]['label'] ?? '')));
            }
            self::assertArrayHasKey('active_protection', $this->dig($this->lang($locale), 'MSC.securitySuite.settingsPage.group'));
        }

        // Every one is read by ProtectionConfig via a schema constant.
        $config = $this->file('src/Settings/SecuritySuiteSettings.php');
        $schema = $this->file('src/Settings/SettingSchema.php');
        foreach ($keys as $key) {
            self::assertMatchesRegularExpression('/const (\w+) = \''.preg_quote($key, '/').'\'/', $schema, $key.' has a schema constant');
            preg_match('/const (\w+) = \''.preg_quote($key, '/').'\'/', $schema, $m);
            self::assertStringContainsString('SettingSchema::'.$m[1], $config, $key.' must be consumed by protectionConfig()');
        }
    }

    public function testTheSettingsScreenSeparatesAnalysisFromActiveProtection(): void
    {
        $en = $this->lang('en')['MSC']['securitySuite']['settingsPage']['group'];

        self::assertSame('Login analysis', $en['login']['title']);
        self::assertStringContainsStringIgnoringCase('never reject or block', $en['login']['hint']);
        self::assertSame('Active Protection', $en['active_protection']['title']);
    }

    public function testFreeAndProSeparationIsEnforcedInTheGate(): void
    {
        $gate = $this->file('src/Protection/ProtectionGate.php');
        self::assertStringContainsString('$this->entitlement->isPro()', $gate);
        self::assertStringContainsString('never touches a tl_user', $gate);
        // No account mutation anywhere in the protection layer.
        foreach (glob(self::ROOT.'/src/Protection/*.php') ?: [] as $path) {
            $src = (string) file_get_contents($path);
            self::assertDoesNotMatchRegularExpression('/UPDATE\s+tl_user|->update\(.?.?tl_user/i', $src, basename($path).' must never write tl_user (#6, #48)');
        }
    }
}
