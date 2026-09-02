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

use Contao\CoreBundle\ContaoCoreBundle;
use Composer\InstalledVersions;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Kernel;

/**
 * Gathers the real, current environment / application / server data the System
 * module and its checks consume. It reads only safe metadata — it never returns
 * APP_SECRET, database credentials, SMTP passwords, API keys, tokens, private
 * keys or a DSN with credentials in it.
 *
 * Where a value genuinely cannot be determined it returns null; callers present
 * that as "Not evaluated", never as healthy.
 */
final class SystemInspector
{
    public function __construct(
        private readonly RequestStack $requestStack,
        private readonly Connection $connection,
        private readonly PhpIniReader $ini,
        private readonly string $environment,
        private readonly bool $debug,
        private readonly string $projectDir,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    // ---- typed accessors used by the checks ------------------------------

    public function environment(): string
    {
        return $this->environment;
    }

    public function isProduction(): bool
    {
        return 'prod' === $this->environment;
    }

    public function isDebug(): bool
    {
        return $this->debug;
    }

    public function iniBool(string $directive): bool
    {
        return $this->ini->bool($directive);
    }

    public function iniString(string $directive): string
    {
        return $this->ini->string($directive);
    }

    /**
     * @return array{secure: bool, httponly: bool, samesite: string, lifetime: int}
     */
    public function sessionCookies(): array
    {
        return [
            'secure' => $this->ini->bool('session.cookie_secure'),
            'httponly' => $this->ini->bool('session.cookie_httponly'),
            'samesite' => strtolower(trim($this->ini->string('session.cookie_samesite'))),
            'lifetime' => $this->ini->int('session.gc_maxlifetime'),
        ];
    }

    public function isHttps(): ?bool
    {
        $request = $this->requestStack->getMainRequest();

        return null !== $request ? $request->isSecure() : null;
    }

    /**
     * @return array{proxies: list<string>, headers: int|null, hosts: list<string>}
     */
    public function trustedInfrastructure(): array
    {
        return [
            'proxies' => Request::getTrustedProxies(),
            'headers' => \defined(Request::class.'::HEADER_X_FORWARDED_FOR') ? Request::getTrustedHeaderSet() : null,
            'hosts' => Request::getTrustedHosts(),
        ];
    }

    public function trustsAnyProxy(): bool
    {
        foreach (Request::getTrustedProxies() as $proxy) {
            $proxy = trim($proxy);

            if ('0.0.0.0/0' === $proxy || '::/0' === $proxy || '*' === $proxy || 'REMOTE_ADDR' === strtoupper($proxy)) {
                return true;
            }
        }

        return false;
    }

    // ---- descriptive data for the screen -------------------------------

    public function contaoVersion(): string
    {
        return ContaoCoreBundle::getVersion();
    }

    public function suiteVersion(): string
    {
        try {
            if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled('vtinnovations/contao-security-suite')) {
                return (string) (InstalledVersions::getPrettyVersion('vtinnovations/contao-security-suite') ?? 'unknown');
            }
        } catch (\Throwable) {
            // fall through
        }

        $composer = $this->projectDir.'/composer.json';
        if (is_file($composer)) {
            $data = json_decode((string) file_get_contents($composer), true);
            if (\is_array($data) && \is_string($data['version'] ?? null)) {
                return $data['version'];
            }
        }

        return 'dev';
    }

    public function symfonyVersion(): string
    {
        return Kernel::VERSION;
    }

    public function phpVersion(): string
    {
        return \PHP_VERSION;
    }

    public function phpSapi(): string
    {
        return \PHP_SAPI;
    }

    public function operatingSystem(): string
    {
        // OS name + kernel release only — never the hostname.
        return trim(\PHP_OS_FAMILY.' ('.php_uname('s').' '.php_uname('r').')');
    }

    public function serverSoftware(): ?string
    {
        $request = $this->requestStack->getMainRequest();
        $value = $request?->server->get('SERVER_SOFTWARE');

        return \is_string($value) && '' !== $value ? $value : null;
    }

    public function behindProxy(): ?bool
    {
        $request = $this->requestStack->getMainRequest();

        if (null === $request) {
            return null;
        }

        foreach (['X-Forwarded-For', 'X-Forwarded-Proto', 'X-Forwarded-Host', 'Forwarded'] as $header) {
            if ($request->headers->has($header)) {
                return true;
            }
        }

        return false;
    }

    public function exposesServerHeader(): ?bool
    {
        $software = $this->serverSoftware();

        if (null === $software) {
            return null;
        }

        // A version number in the Server header is minor information disclosure.
        return (bool) preg_match('#/\d+\.\d+#', $software);
    }

    /**
     * @return array{driver: string, location: string, platform: string|null}
     */
    public function database(): array
    {
        $params = $this->connection->getParams();
        $driver = (string) ($params['driver'] ?? 'unknown');

        $host = strtolower((string) ($params['host'] ?? ''));
        $location = match (true) {
            isset($params['unix_socket']) || isset($params['path']) => 'local socket / file',
            '' === $host => 'not evaluated',
            \in_array($host, ['localhost', '127.0.0.1', '::1'], true) => 'local',
            default => 'remote',
        };

        $platform = null;
        try {
            $platform = $this->connection->getDatabasePlatform()::class;
            $platform = (new \ReflectionClass($platform))->getShortName();
        } catch (\Throwable $e) {
            $this->logger?->info('Security Suite could not determine the database platform.', ['message' => $e->getMessage()]);
        }

        return ['driver' => $driver, 'location' => $location, 'platform' => $platform];
    }

    public function publicDir(): string
    {
        foreach (['public', 'web'] as $candidate) {
            if (is_dir($this->projectDir.'/'.$candidate)) {
                return $candidate.'/';
            }
        }

        return 'not evaluated';
    }

    public function projectName(): string
    {
        return basename($this->projectDir);
    }

    public function varWritable(): ?bool
    {
        $var = $this->projectDir.'/var';

        return is_dir($var) ? is_writable($var) : null;
    }
}
