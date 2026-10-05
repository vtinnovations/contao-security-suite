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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;

/**
 * The remediation decision is explicit for EVERY registered security check, and the claim is
 * backed by code: an "automatic" class has a handler that supports it, an assisted / manual
 * class has guidance, and every remediation sentence exists in both EN and DE.
 *
 * Adding a SecurityCheck without a remediation decision fails this test.
 */
final class RemediationCoverageTest extends TestCase
{
    private const SRC = __DIR__.'/../../src';
    private const LANG = __DIR__.'/../../contao/languages';

    /**
     * @return list<string> every check key declared by a SecurityCheck implementation
     */
    private function registeredCheckKeys(): array
    {
        $keys = [];

        foreach (glob(self::SRC.'/Check/Checks/*.php') ?: [] as $file) {
            $source = (string) file_get_contents($file);

            if (!str_contains($source, 'implements SecurityCheck')) {
                continue;
            }

            self::assertSame(1, preg_match("/function key\(\): string\s*\{\s*return '([a-z0-9_.]+)';/", $source, $m), basename($file).' must declare a literal key');
            $keys[] = $m[1];
        }

        sort($keys);

        return $keys;
    }

    /**
     * @return array<string, list<string>> handler file => check keys it supports
     */
    private function handlerSupport(): array
    {
        $out = [];

        foreach (glob(self::SRC.'/Remediation/Handler/*Handler.php') ?: [] as $file) {
            $source = (string) file_get_contents($file);

            if (str_contains($source, 'abstract class')) {
                continue;
            }

            preg_match_all("/'([a-z0-9_.]+)' === \\\$finding->checkKey/", $source, $m);
            $out[basename($file)] = $m[1];
        }

        return $out;
    }

    public function testEveryRegisteredCheckHasAnExplicitRemediationDecision(): void
    {
        $catalog = new RemediationCatalog();
        $registered = $this->registeredCheckKeys();

        self::assertCount(27, $registered, 'a check was added or removed — record its remediation decision in RemediationCatalog and update this number');

        foreach ($registered as $key) {
            self::assertTrue($catalog->isKnown($key), \sprintf('"%s" has no explicit remediation classification in RemediationCatalog.', $key));
        }
    }

    public function testTheCatalogHoldsNoStaleCheck(): void
    {
        $registered = $this->registeredCheckKeys();

        foreach (array_keys((new RemediationCatalog())->all()) as $key) {
            self::assertContains($key, $registered, \sprintf('RemediationCatalog classifies "%s" but no such check exists.', $key));
        }
    }

    public function testEveryAutomaticClassIsBackedByARealHandlerAndViceVersa(): void
    {
        $catalog = new RemediationCatalog();
        $supported = array_merge(...array_values($this->handlerSupport()));

        foreach ($catalog->all() as $key => $class) {
            if ($class->isAutomatic()) {
                self::assertContains($key, $supported, \sprintf('"%s" is classified %s but no handler supports it.', $key, $class->value));
            } else {
                self::assertNotContains($key, $supported, \sprintf('"%s" has a handler but is classified %s.', $key, $class->value));
            }
        }
    }

    public function testEveryAssistedOrManualCheckHasConcreteGuidance(): void
    {
        $guidance = '';

        foreach (glob(self::SRC.'/Remediation/Guidance/*.php') ?: [] as $file) {
            $guidance .= (string) file_get_contents($file);
        }

        foreach ((new RemediationCatalog())->all() as $key => $class) {
            if (\in_array($class, [RemediationClass::Assisted, RemediationClass::Manual], true)) {
                self::assertStringContainsString("'".$key."'", $guidance, \sprintf('"%s" is %s but no guidance source builds concrete steps for it.', $key, $class->value));
            }
        }
    }

    public function testTheSpecificExpectedClassifications(): void
    {
        $c = new RemediationCatalog();

        // human-only: 2FA enrolment, privilege decisions, ambiguous integrity, abandoned-package migration
        foreach (['authentication.backend_2fa', 'users.admin_hygiene', 'users.privileged_groups', 'files.integrity', 'extensions.abandoned'] as $key) {
            self::assertSame(RemediationClass::Assisted, $c->classFor($key), $key);
        }

        // genuinely manual: no application-level fix exists
        foreach (['authentication.request_token', 'server.php_version', 'contao.version'] as $key) {
            self::assertSame(RemediationClass::Manual, $c->classFor($key), $key);
        }

        // everything the Suite controls has a real action
        foreach (['headers.security_headers', 'headers.hsts', 'headers.https_context', 'csp.configuration', 'csp.policy_quality', 'csp.inline_styles', 'files.sensitive_exposure', 'files.suspicious', 'files.permissions', 'extensions.known_vulnerabilities', 'extensions.composer_integrity', 'server.app_debug', 'system.php_runtime', 'system.session_cookies'] as $key) {
            self::assertSame(RemediationClass::AutoConfirm, $c->classFor($key), $key);
        }

        self::assertSame(RemediationClass::AutoSafe, $c->classFor('suite.hardening'));
    }

    /** Printed with the test run (`--testdox` / `-v`): total / AUTO_SAFE / AUTO_CONFIRM / ASSISTED / MANUAL / NONE. */
    public function testCoverageSummary(): void
    {
        $counts = array_fill_keys(array_map(static fn (RemediationClass $c): string => $c->value, RemediationClass::cases()), 0);

        foreach ((new RemediationCatalog())->all() as $class) {
            ++$counts[$class->value];
        }

        fwrite(\STDERR, \sprintf(
            "\n[remediation coverage] total=%d auto_safe=%d auto_confirm=%d assisted=%d manual=%d none=%d\n",
            array_sum($counts), $counts['auto_safe'], $counts['auto_confirm'], $counts['assisted'], $counts['manual'], $counts['none'],
        ));

        self::assertSame(['auto_safe' => 1, 'auto_confirm' => 14, 'assisted' => 7, 'manual' => 4, 'none' => 1], $counts);
    }

    // ---- translations -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    private function lang(string $locale): array
    {
        $backup = $GLOBALS['TL_LANG'] ?? null;
        $GLOBALS['TL_LANG'] = [];

        include self::LANG.'/'.$locale.'/default.php';
        $lang = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

        if (null === $backup) {
            unset($GLOBALS['TL_LANG']);
        } else {
            $GLOBALS['TL_LANG'] = $backup;
        }

        return $lang;
    }

    /**
     * @return list<string> every literal remediation text key referenced in src/
     */
    private function usedTextKeys(): array
    {
        $keys = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::SRC, \FilesystemIterator::SKIP_DOTS));

        foreach ($it as $file) {
            if ('php' !== $file->getExtension()) {
                continue;
            }

            preg_match_all("/(?:this->t|this->text->t|text->t)\('([a-zA-Z0-9_.]+)'(?!\.)/", (string) file_get_contents($file->getPathname()), $m);
            array_push($keys, ...$m[1]);
        }

        return array_values(array_unique($keys));
    }

    public function testEveryRemediationSentenceExistsInEnglishAndGerman(): void
    {
        $en = $this->lang('en')['remediation']['text'];
        $de = $this->lang('de')['remediation']['text'];

        // the dynamic key families built with a runtime suffix
        $dynamic = [];

        foreach (['noDocumentRoot', 'sapi', 'disabled', 'notWritable'] as $r) {
            $dynamic[] = 'userIni.'.$r;
        }

        foreach (['cdn', 'webserver', 'unknown'] as $s) {
            $dynamic[] = 'guide.source.'.$s;
            $dynamic[] = 'guide.headerAction.'.$s;
        }

        foreach (['changed', 'added', 'removed'] as $t) {
            $dynamic[] = 'guide.integrityChange.'.$t;
        }

        foreach (['monitoring_enabled', 'record_login_events', 'file_scan_enabled', 'file_integrity_enabled', 'advisory_checks_enabled'] as $k) {
            $dynamic[] = 'settings.label.'.$k;
        }

        foreach (['composerUpdate.changeDirect', 'composerUpdate.changeTransitive'] as $k) {
            $dynamic[] = $k;
        }

        foreach ([...$this->usedTextKeys(), ...$dynamic] as $key) {
            self::assertArrayHasKey($key, $en, 'EN missing: '.$key);
            self::assertArrayHasKey($key, $de, 'DE missing: '.$key);
        }
    }

    public function testNoGermanRemediationSentenceIsLeftInEnglish(): void
    {
        $en = $this->lang('en')['remediation']['text'];
        $de = $this->lang('de')['remediation']['text'];

        self::assertSame(array_keys($en), array_keys($de), 'EN and DE remediation text must define the same keys');

        // purely technical lines that read the same in every language
        $languageNeutral = ['phpRuntime.changeIni', 'appDebug.change'];

        foreach ($en as $key => $english) {
            if (\in_array($key, $languageNeutral, true)) {
                continue;
            }

            self::assertNotSame($english, $de[$key], 'DE still carries the English sentence for '.$key);
        }
    }

    public function testEveryInstructionKeyAndActionLabelIsTranslatedInBothLanguages(): void
    {
        $catalog = new RemediationCatalog();

        foreach (['en', 'de'] as $locale) {
            $remediation = $this->lang($locale)['remediation'];

            foreach (array_keys($catalog->all()) as $check) {
                $key = $catalog->instructionKey($check);

                if (null !== $key) {
                    self::assertArrayHasKey($key, $remediation['manual'], $locale.': instruction text missing for '.$check);
                }

                $label = $catalog->rowLabelKey($check);

                if (null !== $label) {
                    self::assertArrayHasKey($label, $remediation['label'], $locale.': action label missing for '.$check);
                }
            }

            foreach (['fixHttps', 'fixPermissions', 'fixPhp', 'updatePackage', 'reviewPermissions', 'viewInstructions', 'inspectChanges', 'configureTwoFactor', 'secureFile', 'fixHeaders', 'applyCsp', 'resolvePackage', 'fixIssue', 'openSystem'] as $label) {
                self::assertArrayHasKey($label, $remediation['label'], $locale.': '.$label);
            }
        }
    }

    public function testEveryHandlerActionLabelResolves(): void
    {
        $labels = $this->lang('en')['remediation']['label'];

        foreach (glob(self::SRC.'/Remediation/Handler/*Handler.php') ?: [] as $file) {
            if (preg_match("/function labelKey\(\): string\s*\{\s*return '([a-zA-Z]+)';/", (string) file_get_contents($file), $m)) {
                self::assertArrayHasKey($m[1], $labels, basename($file).' uses an action label that is not translated');
            }
        }
    }
}
