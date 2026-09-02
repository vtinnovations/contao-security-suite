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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Edition;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\CapturingLogger;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Nothing sensitive ever reaches a log record — not a licence key, a nonce, an MD5, a signature or
 * the Base64 payload — on the success path or any failure path of the inbound delivery endpoint.
 */
final class PacketLogSecrecyTest extends TestCase
{
    private const NONCE = 'nonce-000000000001';

    private SignedRecordFactory $factory;
    private Connection $connection;
    private CapturingLogger $logger;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->logger = new CapturingLogger();
    }

    public function testTheSuccessPathLogsNoSecrets(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]), $this->logger);
        $body = json_encode($this->factory->updateBody(), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $headers = $this->factory->requestHeaders('POST', EditionProfile::DELIVERY_PATH, $body);

        $this->dispatch($wireup, $body, $headers);

        $this->assertNoSecrets([self::NONCE, base64_encode($this->factory->recordBytes()), $headers['X-VT-Signature']]);
    }

    public function testAFailedVerificationLogsNoSecrets(): void
    {
        $wireup = $this->factory->deliveryController($this->connection, null, $this->logger);
        $tampered = base64_encode($this->factory->recordBytes().' ');
        $body = json_encode($this->factory->updateBody(['license_payload_b64' => $tampered]), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $headers = $this->factory->requestHeaders('POST', EditionProfile::DELIVERY_PATH, $body);

        $this->dispatch($wireup, $body, $headers);

        $this->assertNoSecrets([self::NONCE, $tampered, $headers['X-VT-Signature']]);
    }

    /**
     * @param array{controller: mixed} $wireup
     * @param array<string, string> $headers
     */
    private function dispatch(array $wireup, string $body, array $headers): void
    {
        $request = Request::create(EditionProfile::DELIVERY_PATH, 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $body);

        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        ($wireup['controller'])($request);
    }

    /**
     * @param list<string> $extraSecrets
     */
    private function assertNoSecrets(array $extraSecrets): void
    {
        $log = $this->logger->flatten();

        self::assertNotSame('', $log, 'the flow should have logged at least one operational record');
        self::assertStringNotContainsString('CSS-TEST-0000-0000', $log, 'the licence key leaked');
        self::assertStringNotContainsString('license_key', $log);
        self::assertStringNotContainsString('license_payload_b64', $log);
        self::assertStringNotContainsStringIgnoringCase('"signature"', $log);
        self::assertStringNotContainsStringIgnoringCase('"nonce"', $log);
        self::assertDoesNotMatchRegularExpression('/"license_md5"\s*:/', $log);

        foreach ($extraSecrets as $secret) {
            if ('' !== $secret) {
                self::assertStringNotContainsString($secret, $log, 'a sensitive value leaked into the log');
            }
        }
    }
}
