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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\RouterInterface;
use Vtinnovations\ContaoSecuritySuite\Controller\RecordDeliveryController;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionRegistrar;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver;
use Vtinnovations\ContaoSecuritySuite\Edition\VendorExchange;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionNotes;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionRecordStore;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone;
use Vtinnovations\ContaoSecuritySuite\Persistence\ExchangeJournal;
use Vtinnovations\ContaoSecuritySuite\Security\CanonicalForm;
use Vtinnovations\ContaoSecuritySuite\Security\DeliveryAuthenticator;
use Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors;
use Vtinnovations\ContaoSecuritySuite\Security\SealedPackageReader;
use Vtinnovations\ContaoSecuritySuite\Site\HostInventory;

/**
 * Builds genuinely signed licence records for the licensing tests.
 *
 * The key pair is generated per instance and exists only in memory: no product key material is
 * used, invented or committed. Every record therefore runs through the real chain — record
 * signature, seal signature, exact-byte MD5, request signature — rather than a stub.
 */
final class SignedRecordFactory
{
    public const KEY_ID = 'test-2026a';
    public const HOST   = 'example.com';
    public const SECOND = 'staging.example.com';

    /**
     * {@see \Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver} and
     * {@see \Vtinnovations\ContaoSecuritySuite\Security\DeliveryAuthenticator} both judge against the
     * real `time()` (there is no injectable clock in the ported chain), so record dates and request
     * timestamps are all relative to "now".
     */
    public static function now(): int
    {
        return time();
    }

    private readonly string $secretKey;
    private readonly string $publicKeyRaw;

    public function __construct()
    {
        $pair               = sodium_crypto_sign_keypair();
        $this->secretKey    = sodium_crypto_sign_secretkey($pair);
        $this->publicKeyRaw = sodium_crypto_sign_publickey($pair);
    }

    public static function isSupported(): bool
    {
        return \function_exists('sodium_crypto_sign_keypair');
    }

    /**
     * @param list<string> $purposes
     */
    public function anchors(array $purposes = [
        ReleaseAnchors::PURPOSE_RECORD,
        ReleaseAnchors::PURPOSE_ENVELOPE,
        ReleaseAnchors::PURPOSE_REQUEST,
    ]): ReleaseAnchors {
        return new ReleaseAnchors([[
            'id'        => self::KEY_ID,
            'algorithm' => 'ed25519',
            'key'       => base64_encode($this->publicKeyRaw),
            'purposes'  => $purposes,
            'from'      => 0,
            'until'     => null,
        ]]);
    }

    public function sign(string $canonical): string
    {
        return base64_encode(sodium_crypto_sign_detached($canonical, $this->secretKey));
    }

    /**
     * @return array<string, mixed>
     */
    public static function recordFields(string $tier = 'pro'): array
    {
        $lifetime = 'pro' === $tier;

        return [
            'schema_version'      => EditionProfile::SCHEMA,
            'project'             => EditionProfile::PROJECT,
            'project_slug'        => EditionProfile::SLUG,
            'license_key'         => 'CSS-TEST-0000-0000',
            'license_domain'      => self::HOST,
            'license_domains'     => [self::HOST, self::SECOND],
            'license_max_domains' => 3,
            'license_package'     => $tier,
            'license_features'    => [],
            'license_version'     => 7,
            'license_issued_at'   => self::now() - 86400,
            'license_starts_at'   => self::now() - 86400,
            'license_expires_at'  => $lifetime ? null : self::now() + 2592000,
            'license_lifetime'    => $lifetime,
            'license_verified_at' => self::now(),
            'free_available'      => true,
            'validation_status'   => 'valid',
        ];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    public function recordBytes(array $overrides = [], string $tier = 'pro'): string
    {
        $fields = array_merge(self::recordFields($tier), $overrides);
        $canonical = (new CanonicalForm())->signedBytes($fields);
        $fields['signature'] = $this->sign($canonical);

        return json_encode($fields, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /** A pre-multi-domain record: authentic, but missing the schema-2 host fields. */
    public function legacyRecordBytes(array $overrides = [], string $tier = 'pro'): string
    {
        $fields = array_merge(self::recordFields($tier), $overrides);
        unset($fields['license_domains'], $fields['license_max_domains']);
        $canonical = (new CanonicalForm())->signedBytes($fields);
        $fields['signature'] = $this->sign($canonical);

        return json_encode($fields, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array<string, mixed>
     */
    public function seal(string $recordBytes, array $overrides = []): array
    {
        $recordVersion = (int) (json_decode($recordBytes, true)['license_version'] ?? 7);

        $seal = array_merge([
            'project'             => EditionProfile::PROJECT,
            'project_slug'        => EditionProfile::SLUG,
            'license_version'     => $recordVersion,
            'license_md5'         => md5($recordBytes),
            'generated_at'        => self::now(),
            'key_id'              => self::KEY_ID,
            'signature_algorithm' => 'ed25519',
        ], $overrides);

        $seal['signature'] = $this->sign((new CanonicalForm())->signedBytes($seal));

        return $seal;
    }

    /**
     * @param array<string, mixed> $recordOverrides
     *
     * @return array{payload_b64: string, integrity: array<string, mixed>, bytes: string}
     */
    public function wire(array $recordOverrides = [], string $tier = 'pro'): array
    {
        $bytes = $this->recordBytes($recordOverrides, $tier);

        return [
            'payload_b64' => base64_encode($bytes),
            'integrity'   => $this->seal($bytes),
            'bytes'       => $bytes,
        ];
    }

    /** A {@see HostInventory} over an in-memory SQLite DB with one root, and an optional served host. */
    public function hosts(Connection $connection, ?string $servedHost = self::HOST): HostInventory
    {
        $stack = new RequestStack();

        if (null !== $servedHost) {
            $stack->push(Request::create('https://' . $servedHost . '/'));
        }

        // 'localhost' is HostInventory's "unconfigured" sentinel — it is filtered out of
        // configured(), so a null served host models an installation with no domain at all.
        return new HostInventory($connection, $stack, $this->router($servedHost ?? 'localhost'));
    }

    private function router(string $host): RouterInterface
    {
        $context = new RequestContext();
        $context->setHost($host);

        return new class($context) implements RouterInterface {
            public function __construct(private RequestContext $context)
            {
            }

            public function setContext(RequestContext $context): void
            {
                $this->context = $context;
            }

            public function getContext(): RequestContext
            {
                return $this->context;
            }

            public function getRouteCollection(): \Symfony\Component\Routing\RouteCollection
            {
                return new \Symfony\Component\Routing\RouteCollection();
            }

            public function generate(string $name, array $parameters = [], int $referenceType = self::ABSOLUTE_PATH): string
            {
                return '/' . $name;
            }

            public function match(string $pathinfo): array
            {
                return [];
            }
        };
    }

    /**
     * A {@see EditionResolver} whose store is a fresh temp directory. Pass $recordBytes to seed it.
     */
    public function resolver(Connection $connection, ?string $recordBytes = null, ?string $servedHost = self::HOST): EditionResolver
    {
        $dir = sys_get_temp_dir() . '/css-lic-' . bin2hex(random_bytes(6));
        @mkdir($dir . '/var/contao_security_suite/state', 0777, true);

        if (null !== $recordBytes) {
            file_put_contents($dir . '/var/contao_security_suite/state/record.json', $recordBytes);
        }

        return new EditionResolver(
            new EditionRecordStore($dir),
            new CanonicalForm(),
            $this->anchors(),
            $this->hosts($connection, $servedHost),
            new EditionNotes($dir),
            new EditionTombstone($dir),
        );
    }

    /** A private temp state directory (contains var/contao_security_suite/state). */
    public function tempDir(): string
    {
        $dir = sys_get_temp_dir() . '/css-lic-' . bin2hex(random_bytes(6));
        @mkdir($dir . '/var/contao_security_suite/state', 0777, true);

        return $dir;
    }

    /**
     * A fully wired {@see RecordDeliveryController} plus the store behind it, over a fresh temp
     * directory. Seed the store by passing $seedRecordBytes.
     *
     * @return array{controller: RecordDeliveryController, store: EditionRecordStore, resolver: EditionResolver, tombstone: EditionTombstone, notes: EditionNotes, dir: string}
     */
    public function deliveryController(Connection $connection, ?string $seedRecordBytes = null, ?LoggerInterface $logger = null, ?string $servedHost = self::HOST): array
    {
        $dir = $this->tempDir();

        if (null !== $seedRecordBytes) {
            file_put_contents($dir . '/var/contao_security_suite/state/record.json', $seedRecordBytes);
        }

        $canonical = new CanonicalForm();
        $anchors = $this->anchors();
        $store = new EditionRecordStore($dir);
        $journal = new ExchangeJournal($dir);
        $notes = new EditionNotes($dir);
        $tombstone = new EditionTombstone($dir);
        $hosts = $this->hosts($connection, $servedHost);
        $resolver = new EditionResolver($store, $canonical, $anchors, $hosts, $notes, $tombstone);

        $registrar = new EditionRegistrar(
            new VendorExchange(null, $logger),
            new SealedPackageReader($canonical, $anchors),
            $resolver,
            $store,
            $notes,
            $journal,
            $hosts,
            $anchors,
            $tombstone,
        );

        $controller = new RecordDeliveryController(
            new DeliveryAuthenticator($anchors, $journal),
            $registrar,
            $logger,
        );

        return ['controller' => $controller, 'store' => $store, 'resolver' => $resolver, 'tombstone' => $tombstone, 'notes' => $notes, 'dir' => $dir];
    }

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array<string, mixed>
     */
    public function updateBody(array $overrides = [], array $recordOverrides = []): array
    {
        $wire = $this->wire($recordOverrides);

        return array_merge([
            'action'             => 'license_update',
            'project'            => EditionProfile::PROJECT,
            'project_slug'       => EditionProfile::SLUG,
            'product_id'         => EditionProfile::PRODUCT_ID,
            'domain'             => self::HOST,
            'request_id'         => 'req-00000001',
            'timestamp'          => self::now(),
            'nonce'              => 'nonce-000000000001',
            'license_payload_b64' => $wire['payload_b64'],
            'integrity'          => $wire['integrity'],
        ], $overrides);
    }

    /**
     * @return array<string, string>
     */
    public function requestHeaders(string $method, string $path, string $rawBody, int $timestamp = 0, string $requestId = 'req-00000001', string $nonce = 'nonce-000000000001'): array
    {
        $timestamp = 0 === $timestamp ? self::now() : $timestamp;
        $message = implode("\n", [strtoupper($method), $path, $requestId, (string) $timestamp, $nonce, hash('sha256', $rawBody)]);

        return [
            'X-VT-Request-ID' => $requestId,
            'X-VT-Timestamp'  => (string) $timestamp,
            'X-VT-Nonce'      => $nonce,
            'X-VT-Key-ID'     => self::KEY_ID,
            'X-VT-Signature'  => $this->sign($message),
        ];
    }
}
