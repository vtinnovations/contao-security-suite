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

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Vtinnovations\ContaoSecuritySuite\Edition\VendorExchange;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\CapturingLogger;

/**
 * The client-initiated half of the exchange only fetches: it decides nothing. Every failure is a
 * safe category and the request only ever goes to the one fixed V-T.ONE host.
 */
final class VendorExchangeTest extends TestCase
{
    public function testAValidAnswerIsReturnedAsOk(): void
    {
        $exchange = $this->withResponder(static function (array $body): MockResponse {
            return new MockResponse(
                json_encode(['status' => 'valid', 'request_id' => $body['request_id'], 'license_payload_b64' => 'x', 'integrity' => ['a' => 1]]),
                ['response_headers' => ['content-type' => 'application/json']],
            );
        });

        $result = $exchange->exchange('CSS-KEY', 'example.com', VendorExchange::ACTION_ACTIVATE);

        self::assertSame(VendorExchange::OK, $result['category']);
        self::assertSame('x', $result['payload_b64']);
    }

    public function testTheRequestGoesOnlyToTheFixedVendorHost(): void
    {
        $seen = null;
        $client = new MockHttpClient(static function (string $method, string $url) use (&$seen): MockResponse {
            $seen = $url;

            return new MockResponse('{}', ['response_headers' => ['content-type' => 'application/json']]);
        });

        (new VendorExchange($client))->exchange('K', 'example.com', VendorExchange::ACTION_ACTIVATE);

        self::assertSame('https://www.v-t.one/api/v1/verify', $seen);
    }

    public function testAFiveHundredIsUnavailable(): void
    {
        $exchange = new VendorExchange(new MockHttpClient(new MockResponse('boom', ['http_code' => 503])));

        self::assertSame(VendorExchange::UNAVAILABLE, $exchange->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testANonJsonBodyIsUnreadable(): void
    {
        $exchange = new VendorExchange(new MockHttpClient(new MockResponse('<html></html>', ['response_headers' => ['content-type' => 'text/html']])));

        self::assertSame(VendorExchange::UNREADABLE, $exchange->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testAMismatchedRequestIdIsUnreadable(): void
    {
        $exchange = new VendorExchange(new MockHttpClient(new MockResponse(
            json_encode(['status' => 'valid', 'request_id' => 'someone-elses-id']),
            ['response_headers' => ['content-type' => 'application/json']],
        )));

        self::assertSame(VendorExchange::UNREADABLE, $exchange->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testAStatusOtherThanValidIsDenied(): void
    {
        $exchange = $this->withResponder(static fn (array $body): MockResponse => new MockResponse(
            json_encode(['status' => 'revoked', 'request_id' => $body['request_id']]),
            ['response_headers' => ['content-type' => 'application/json']],
        ));

        self::assertSame(VendorExchange::DENIED, $exchange->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testTransportFailureIsUnavailable(): void
    {
        $exchange = new VendorExchange(new MockHttpClient(static function (): MockResponse {
            throw new \Symfony\Component\HttpClient\Exception\TransportException('offline');
        }));

        self::assertSame(VendorExchange::UNAVAILABLE, $exchange->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testNoHttpClientIsUnavailable(): void
    {
        self::assertSame(VendorExchange::UNAVAILABLE, (new VendorExchange(null))->exchange('K', 'example.com', 'activate')['category']);
    }

    public function testTheLogNeverCarriesTheKeyOrPacket(): void
    {
        $logger = new CapturingLogger();
        $exchange = new VendorExchange(
            new MockHttpClient(new MockResponse('{}', ['response_headers' => ['content-type' => 'application/json']])),
            $logger,
        );

        $exchange->exchange('CSS-SECRET-KEY-1234', 'example.com', 'activate');

        $flat = $logger->flatten();
        self::assertNotSame('', $flat);
        self::assertStringNotContainsString('CSS-SECRET-KEY-1234', $flat);
        self::assertStringNotContainsString('license_key', $flat);
        self::assertStringNotContainsString('nonce', $flat);
    }

    private function withResponder(callable $responder): VendorExchange
    {
        return new VendorExchange(new MockHttpClient(static function (string $method, string $url, array $options) use ($responder): MockResponse {
            $body = json_decode($options['body'] ?? '{}', true) ?: [];

            return $responder(\is_array($body) ? $body : []);
        }));
    }
}
