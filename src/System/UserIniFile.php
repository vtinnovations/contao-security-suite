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

namespace Vtinnovations\ContaoSecuritySuite\System;

/**
 * The project-local PHP configuration file (`.user.ini`) in the document root, as a safe,
 * minimal writer.
 *
 * `.user.ini` is read by PHP under CGI / FastCGI / FPM only, re-read after
 * `user_ini.cache_ttl` seconds, and can only set PHP_INI_PERDIR / PHP_INI_USER / PHP_INI_ALL
 * directives. This class therefore:
 *
 *  - reports exactly why it cannot be used ({@see self::unsupportedReason()}) instead of
 *    pretending (mod_php, a CLI run, no document root, not writable);
 *  - preserves every unrelated line, comment and directive verbatim;
 *  - confines its own lines to one marked block, replacing the value in place when the
 *    administrator already set the same directive themselves;
 *  - writes atomically and returns the previous content so the caller can roll back;
 *  - never touches a global php.ini.
 */
class UserIniFile
{
    private const BEGIN = '; BEGIN Contao Security Suite (managed)';
    private const END = '; END Contao Security Suite (managed)';

    /** SAPIs that honour `.user.ini`. */
    private const SAPIS = ['fpm-fcgi', 'cgi-fcgi', 'cgi', 'litespeed', 'frankenphp'];

    public function __construct(
        private readonly string $projectDir,
        private readonly PhpIniReader $ini = new PhpIniReader(),
        private readonly ?string $sapi = null,
    ) {
    }

    public function documentRoot(): ?string
    {
        $root = rtrim($this->projectDir, '/');

        foreach (['public', 'web'] as $dir) {
            if (is_dir($root.'/'.$dir)) {
                return $root.'/'.$dir;
            }
        }

        return null;
    }

    public function path(): ?string
    {
        $docRoot = $this->documentRoot();

        return null === $docRoot ? null : $docRoot.'/'.$this->filename();
    }

    public function filename(): string
    {
        $name = trim($this->ini->string('user_ini.filename'));

        return '' !== $name && !str_contains($name, '/') && !str_contains($name, '\\') ? $name : '.user.ini';
    }

    /**
     * Null when `.user.ini` can be used here; otherwise a translation key suffix naming the reason.
     */
    public function unsupportedReason(): ?string
    {
        if (null === $this->documentRoot()) {
            return 'noDocumentRoot';
        }

        $sapi = $this->sapi ?? \PHP_SAPI;

        if (!\in_array($sapi, self::SAPIS, true)) {
            return 'sapi';
        }

        if ('' === trim($this->ini->string('user_ini.filename'))) {
            return 'disabled';
        }

        $path = $this->path();

        if (is_file($path) ? !is_writable($path) : !is_writable((string) $this->documentRoot())) {
            return 'notWritable';
        }

        return null;
    }

    public function cacheTtl(): int
    {
        $ttl = $this->ini->int('user_ini.cache_ttl');

        return $ttl > 0 ? $ttl : 300;
    }

    public function exists(): bool
    {
        $path = $this->path();

        return null !== $path && is_file($path);
    }

    public function read(): string
    {
        $path = $this->path();

        return null !== $path && is_file($path) ? (string) @file_get_contents($path) : '';
    }

    /**
     * The directive => value map the file currently declares (managed block included).
     *
     * @return array<string, string>
     */
    public function directives(): array
    {
        return self::parse($this->read());
    }

    /**
     * Apply directives, preserving everything else. Returns the previous content (null when
     * the file did not exist) for the rollback snapshot.
     *
     * @param array<string, string> $directives name => value (already in ini notation, e.g. "Off", "Lax")
     *
     * @throws \RuntimeException
     */
    public function apply(array $directives): ?string
    {
        $path = $this->path() ?? throw new \RuntimeException('There is no document root.');
        $previous = is_file($path) ? (string) @file_get_contents($path) : null;

        $this->write($path, self::merge($previous ?? '', $directives));

        return $previous;
    }

    /**
     * Restore the file to a previous state (null = it did not exist, so it is removed).
     *
     * @throws \RuntimeException
     */
    public function restore(?string $previous): void
    {
        $path = $this->path() ?? throw new \RuntimeException('There is no document root.');

        if (null === $previous) {
            if (is_file($path) && !@unlink($path)) {
                throw new \RuntimeException('The file could not be removed.');
            }

            return;
        }

        $this->write($path, $previous);
    }

    /**
     * Whether every directive is present in the file with the expected value.
     *
     * @param array<string, string> $expected
     */
    public function declares(array $expected): bool
    {
        $actual = array_change_key_case($this->directives(), CASE_LOWER);

        foreach ($expected as $name => $value) {
            $have = $actual[strtolower($name)] ?? null;

            if (null === $have || self::normalise($have) !== self::normalise($value)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, string> $directives
     */
    public static function merge(string $existing, array $directives): string
    {
        $existing = str_replace("\r\n", "\n", $existing);

        // 1. drop our previous managed block
        $existing = (string) preg_replace('/\n?'.preg_quote(self::BEGIN, '/').'.*?'.preg_quote(self::END, '/').'\n?/s', "\n", $existing);

        $lines = '' === trim($existing) ? [] : explode("\n", rtrim($existing, "\n"));
        $remaining = $directives;

        // 2. change the value in place where the administrator already set the directive
        foreach ($lines as $i => $line) {
            if (!preg_match('/^\s*([A-Za-z0-9_.]+)\s*=/', $line, $m)) {
                continue;
            }

            foreach ($remaining as $name => $value) {
                if (0 === strcasecmp($m[1], $name)) {
                    $lines[$i] = $name.' = '.$value;
                    unset($remaining[$name]);
                }
            }
        }

        // 3. everything left goes into one marked block at the end
        if ([] !== $remaining) {
            if ([] !== $lines) {
                $lines[] = '';
            }

            $lines[] = self::BEGIN;

            foreach ($remaining as $name => $value) {
                $lines[] = $name.' = '.$value;
            }

            $lines[] = self::END;
        }

        return implode("\n", $lines)."\n";
    }

    /**
     * @return array<string, string>
     */
    public static function parse(string $content): array
    {
        $out = [];

        foreach (explode("\n", str_replace("\r\n", "\n", $content)) as $line) {
            if (preg_match('/^\s*([A-Za-z0-9_.]+)\s*=\s*"?([^";]*?)"?\s*(?:;.*)?$/', $line, $m)) {
                $out[$m[1]] = trim($m[2]);
            }
        }

        return $out;
    }

    private static function normalise(string $value): string
    {
        $v = strtolower(trim($value));

        return match ($v) {
            '1', 'on', 'true', 'yes' => '1',
            '0', 'off', 'false', 'no', '' => '0',
            default => $v,
        };
    }

    private function write(string $path, string $content): void
    {
        $tmp = $path.'.secsuite-'.bin2hex(random_bytes(4)).'.tmp';

        if (false === @file_put_contents($tmp, $content)) {
            throw new \RuntimeException('The PHP configuration file could not be written.');
        }

        if (is_file($path)) {
            @chmod($tmp, @fileperms($path) & 0777);
        } else {
            @chmod($tmp, 0644);
        }

        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            throw new \RuntimeException('The PHP configuration file could not be replaced.');
        }
    }
}
