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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Security;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The public server-initiated delivery endpoint: authenticate (vt-one/request-sig-v1), reserve,
 * verify, apply. A forged, replayed, stale, foreign-host or older packet must never reach active
 * state, and every refusal is the same bare 401.
 */
final class RecordDeliveryEndpointTest extends TestCase
{
    private const PATH = EditionProfile::DELIVERY_PATH;

    private SignedRecordFactory $factory;
    private Connection $connection;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
    }

    /**
     * @param array<string, mixed> $bodyOverrides
     * @param array<string, string>|null $headers
     */
    private function send(array $wireup, array $bodyOverrides = [], array $recordOverrides = [], ?array $headers = null, string $method = 'POST', ?string $contentType = 'application/json'): \Symfony\Component\HttpFoundation\JsonResponse
    {
        $body = json_encode($this->factory->updateBody($bodyOverrides, $recordOverrides), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $headers ??= $this->factory->requestHeaders($method, self::PATH, $body);

        $server = null !== $contentType ? ['CONTENT_TYPE' => $contentType] : [];
        $request = Request::create(self::PATH, $method, [], [], [], $server, $body);

        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return ($wireup['controller'])($request);
    }

    public function testAValidSignedDeliveryIsApplied(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]));

        $response = $this->send($wireup);

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('"status":"updated"', (string) $response->getContent());
        self::assertNotNull($wireup['store']->readRecord());
        self::assertSame(7, json_decode((string) $wireup['store']->readRecord(), true)['license_version']);
    }

    public function testAnExactRetryIsIdempotent(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]));
        $body = json_encode($this->factory->updateBody(), JSON_UNESCAPED_SLASHES);
        $headers = $this->factory->requestHeaders('POST', self::PATH, $body);

        $first = $this->send($wireup, [], [], $headers);
        self::assertStringContainsString('"status":"updated"', (string) $first->getContent());

        $repeat = $this->send($wireup, [], [], $headers);
        self::assertSame(200, $repeat->getStatusCode());
        self::assertStringContainsString('"status":"already_processed"', (string) $repeat->getContent());
    }

    public function testAGetAnswers405NotFound(): void
    {
        $wireup = $this->factory->deliveryController($this->connection);
        $request = Request::create(self::PATH, 'GET');

        $response = ($wireup['controller'])($request);

        self::assertSame(405, $response->getStatusCode());
        self::assertSame('POST', $response->headers->get('Allow'));
    }

    public function testANonJsonContentTypeIsRejected(): void
    {
        $wireup = $this->factory->deliveryController($this->connection);

        self::assertSame(415, $this->send($wireup, contentType: 'text/plain')->getStatusCode());
    }

    public function testAnUnsignedRequestIsRejected(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, null);
        $body = json_encode($this->factory->updateBody(), JSON_UNESCAPED_SLASHES);
        $request = Request::create(self::PATH, 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        $response = ($wireup['controller'])($request);

        self::assertSame(401, $response->getStatusCode());
        self::assertNull($wireup['store']->readRecord(), 'Nothing may be written for an unsigned request.');
    }

    public function testAStaleTimestampIsRejected(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]));
        $stale = time() - 4000;
        $body = json_encode($this->factory->updateBody(['timestamp' => $stale]), JSON_UNESCAPED_SLASHES);
        $headers = $this->factory->requestHeaders('POST', self::PATH, $body, $stale);

        $response = $this->send($wireup, ['timestamp' => $stale], [], $headers);

        self::assertSame(401, $response->getStatusCode());
    }

    public function testAnOlderVersionCannotRollTheInstallationBack(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 9]));

        $response = $this->send($wireup, [], ['license_version' => 8]);

        self::assertSame(409, $response->getStatusCode());
        self::assertSame(9, json_decode((string) $wireup['store']->readRecord(), true)['license_version']);
    }

    public function testAPacketForAnotherHostIsRejected(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]));

        $response = $this->send($wireup, ['domain' => 'someone-else.example'], [
            'license_domain' => 'someone-else.example',
            'license_domains' => ['someone-else.example'],
        ]);

        self::assertContains($response->getStatusCode(), [401, 403]);
        self::assertSame(5, json_decode((string) $wireup['store']->readRecord(), true)['license_version']);
    }

    public function testHeaderBodyMetadataMustAgree(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]));
        $body = json_encode($this->factory->updateBody(['nonce' => 'nonce-body-differs']), JSON_UNESCAPED_SLASHES);
        // Sign the headers with a different nonce than the body carries.
        $headers = $this->factory->requestHeaders('POST', self::PATH, $body, time(), 'req-00000001', 'nonce-header-differs');

        $response = $this->send($wireup, ['nonce' => 'nonce-body-differs'], [], $headers);

        self::assertSame(401, $response->getStatusCode());
    }
}
