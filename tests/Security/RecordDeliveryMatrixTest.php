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
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\CapturingLogger;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The updater acceptance matrix of the V-T.ONE licence-updater profile, executed through the real
 * controller → authenticator → registrar → store path: shape limits, request authentication, replay and
 * idempotency, package integrity, entitlement outcome and rollback resistance. Complements
 * {@see RecordDeliveryEndpointTest} (the happy path and the revocation / transfer flows).
 */
final class RecordDeliveryMatrixTest extends TestCase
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
     * @param array{controller: object, store: object} $wire
     * @param array<string, mixed>                     $body
     * @param array<string, string>|null               $headers
     */
    private function post(array $wire, array $body, ?array $headers = null, ?string $raw = null, ?string $requestId = null, ?string $nonce = null): JsonResponse
    {
        $raw ??= (string) json_encode($body, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $headers ??= $this->factory->requestHeaders('POST', self::PATH, $raw, 0, $requestId ?? (string) ($body['request_id'] ?? 'req-00000001'), $nonce ?? (string) ($body['nonce'] ?? 'nonce-000000000001'));
        $request = Request::create(self::PATH, 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $raw);

        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return ($wire['controller'])($request);
    }

    private function wire(int $installedVersion = 5): array
    {
        return $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => $installedVersion]));
    }

    private function installedVersion(array $wire): int
    {
        return (int) (json_decode((string) $wire['store']->readRecord(), true)['license_version'] ?? 0);
    }

    // ---- shape limits -----------------------------------------------------------------------------

    public function testAnOversizedBodyIsRefusedBeforeItIsRead(): void
    {
        $wire = $this->wire();
        $request = Request::create(self::PATH, 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json', 'HTTP_CONTENT_LENGTH' => (string) (200 * 1024)], '{}');

        self::assertSame(413, ($wire['controller'])($request)->getStatusCode());
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testAnUnsupportedActionIsRefusedEvenWithAValidSignature(): void
    {
        $wire = $this->wire();

        foreach (['revoke', 'disable', 'deactivate', 'delete', ''] as $action) {
            $body = $this->factory->updateBody(['action' => $action]);
            self::assertSame(401, $this->post($wire, $body)->getStatusCode(), 'action "'.$action.'" has no public verb');
        }

        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testAnotherProjectOrProductIsRefused(): void
    {
        $wire = $this->wire();

        foreach ([['project_slug' => 'file-inspector'], ['product_id' => 'someone-elses-product']] as $override) {
            self::assertSame(401, $this->post($wire, $this->factory->updateBody($override))->getStatusCode());
        }

        self::assertSame(5, $this->installedVersion($wire));
    }

    // ---- request authentication --------------------------------------------------------------------

    public function testAnUnknownKeyIdOrABadRequestSignatureIsRefused(): void
    {
        $wire = $this->wire();
        $body = $this->factory->updateBody(['license_payload_b64' => $this->factory->wire(['license_version' => 6])['payload_b64']]);
        $raw = (string) json_encode($body, JSON_UNESCAPED_SLASHES);
        $good = $this->factory->requestHeaders('POST', self::PATH, $raw);

        self::assertSame(401, $this->post($wire, $body, ['X-VT-Key-ID' => 'not-a-pinned-key'] + $good)->getStatusCode(), 'unknown key id');

        $forged = $good;
        $forged['X-VT-Signature'] = base64_encode(str_repeat('x', 64));
        self::assertSame(401, $this->post($wire, $body, $forged)->getStatusCode(), 'bad request signature');

        // a signature over a different body (the packet was altered after signing)
        $other = $this->factory->requestHeaders('POST', self::PATH, $raw.' ');
        self::assertSame(401, $this->post($wire, $body, $other)->getStatusCode(), 'signature for another body');
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testASignatureForAnotherPathOrMethodIsRefused(): void
    {
        $wire = $this->wire();
        $body = $this->factory->updateBody();
        $raw = (string) json_encode($body, JSON_UNESCAPED_SLASHES);

        self::assertSame(401, $this->post($wire, $body, $this->factory->requestHeaders('POST', '/rest/api/v1/other-license-updater', $raw))->getStatusCode());
        self::assertSame(401, $this->post($wire, $body, $this->factory->requestHeaders('PUT', self::PATH, $raw))->getStatusCode());
    }

    // ---- replay and idempotency -----------------------------------------------------------------------

    public function testAReusedNonceUnderANewRequestIdIsRefused(): void
    {
        $wire = $this->wire();
        $first = $this->factory->updateBody(['request_id' => 'req-00000001', 'nonce' => 'nonce-shared-0001'], ['license_version' => 6]);
        self::assertSame(200, $this->post($wire, $first)->getStatusCode());

        // a different request id, the SAME single-use nonce
        $replay = $this->factory->updateBody(['request_id' => 'req-00000002', 'nonce' => 'nonce-shared-0001'], ['license_version' => 7]);
        self::assertSame(401, $this->post($wire, $replay)->getStatusCode(), 'a nonce is single-use');
        self::assertSame(6, $this->installedVersion($wire));
    }

    public function testTheSameRequestIdWithADifferentBodyIsRefused(): void
    {
        $wire = $this->wire();
        self::assertSame(200, $this->post($wire, $this->factory->updateBody(['request_id' => 'req-00000001'], ['license_version' => 6]))->getStatusCode());

        // an attempt to reuse an accepted identity for new content
        $changed = $this->factory->updateBody(['request_id' => 'req-00000001', 'nonce' => 'nonce-000000000001'], ['license_version' => 8]);
        self::assertSame(401, $this->post($wire, $changed)->getStatusCode());
        self::assertSame(6, $this->installedVersion($wire));
    }

    public function testAnExactReplayAnswersAlreadyProcessedAndNeverReapplies(): void
    {
        $wire = $this->wire();
        $body = $this->factory->updateBody([], ['license_version' => 6]);
        $raw = (string) json_encode($body, JSON_UNESCAPED_SLASHES);
        $headers = $this->factory->requestHeaders('POST', self::PATH, $raw);

        $first = $this->post($wire, $body, $headers, $raw);
        $second = $this->post($wire, $body, $headers, $raw);

        self::assertStringContainsString('"status":"updated"', (string) $first->getContent());
        self::assertStringContainsString('"status":"already_processed"', (string) $second->getContent());
        self::assertStringContainsString('"license_version":6', (string) $second->getContent());
        self::assertSame(6, $this->installedVersion($wire));
    }

    // ---- package integrity ----------------------------------------------------------------------------

    public function testAnExactByteMd5MismatchIsRefused(): void
    {
        $wire = $this->wire();
        $package = $this->factory->wire(['license_version' => 6]);
        // the payload is altered by one byte after the envelope was signed over the original bytes
        $altered = base64_encode($package['bytes'].' ');
        $body = $this->factory->updateBody(['license_payload_b64' => $altered, 'integrity' => $package['integrity']]);

        self::assertSame(401, $this->post($wire, $body)->getStatusCode());
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testAnInvalidIntegrityEnvelopeSignatureIsRefused(): void
    {
        $wire = $this->wire();
        $package = $this->factory->wire(['license_version' => 6]);
        $integrity = $package['integrity'];
        $integrity['signature'] = base64_encode(str_repeat('z', 64));

        self::assertSame(401, $this->post($wire, $this->factory->updateBody(['integrity' => $integrity]))->getStatusCode());
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testAnInvalidLicenceDocumentSignatureIsRefusedEvenWhenTheEnvelopeIsGenuine(): void
    {
        $wire = $this->wire();
        $fields = SignedRecordFactory::recordFields();
        $fields['license_version'] = 6;
        $fields['signature'] = base64_encode(str_repeat('q', 64)); // not V-T.ONE's signature
        $bytes = (string) json_encode($fields, JSON_UNESCAPED_SLASHES);
        // the envelope IS genuinely signed over these exact bytes — only the licence document is forged
        $body = $this->factory->updateBody(['license_payload_b64' => base64_encode($bytes), 'integrity' => $this->factory->seal($bytes)]);

        self::assertSame(401, $this->post($wire, $body)->getStatusCode());
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testAnEditionUpgradeWithoutAResignIsRefused(): void
    {
        // a Free record whose package is edited to "pro" and whose envelope MD5 is recomputed
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5], 'free'));
        $fields = json_decode($this->factory->recordBytes(['license_version' => 6], 'free'), true);
        $fields['license_package'] = 'pro';
        $bytes = (string) json_encode($fields, JSON_UNESCAPED_SLASHES);
        $body = $this->factory->updateBody(['license_payload_b64' => base64_encode($bytes), 'integrity' => $this->factory->seal($bytes)]);

        self::assertSame(401, $this->post($wire, $body)->getStatusCode());
        $wire['resolver']->reset();
        self::assertFalse($wire['resolver']->state()->isPaid(), 'the edited edition never took effect');
    }

    // ---- entitlement outcome ------------------------------------------------------------------------------

    public function testEqualAndLowerVersionsAreRefusedAsRollback(): void
    {
        $wire = $this->wire(9);

        foreach ([9, 8, 1] as $i => $version) {
            $body = $this->factory->updateBody(['request_id' => 'req-0000000'.($i + 1), 'nonce' => 'nonce-00000000'.($i + 1)], ['license_version' => $version]);
            self::assertSame(409, $this->post($wire, $body)->getStatusCode(), 'version '.$version);
        }

        self::assertSame(9, $this->installedVersion($wire));
    }

    public function testAPositiveStateForAHostOutsideItsOwnDomainSetIsRefused(): void
    {
        $wire = $this->wire();
        $body = $this->factory->updateBody([], [
            'license_version' => 6,
            'license_domain' => SignedRecordFactory::HOST,
            'license_domains' => [SignedRecordFactory::SECOND], // positive state, own host not in the set
        ]);

        self::assertContains($this->post($wire, $body)->getStatusCode(), [401, 403, 409]);
        self::assertSame(5, $this->installedVersion($wire));
    }

    public function testMultiDomainRemovalRevokesOnlyTheRemovedHost(): void
    {
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::SECOND);
        $a = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]), servedHost: SignedRecordFactory::HOST);
        $b = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]), servedHost: SignedRecordFactory::SECOND);
        $newSet = [SignedRecordFactory::SECOND];

        // v6: example.com is removed from {example.com, staging.example.com}; staging stays
        $this->post($a, $this->factory->updateBody(['domain' => SignedRecordFactory::HOST], ['license_version' => 6, 'validation_status' => 'revoked', 'license_domain' => SignedRecordFactory::HOST, 'license_domains' => $newSet]));
        $this->post($b, $this->factory->updateBody(['domain' => SignedRecordFactory::SECOND], ['license_version' => 6, 'license_domain' => SignedRecordFactory::SECOND, 'license_domains' => $newSet]));
        $a['resolver']->reset();
        $b['resolver']->reset();

        self::assertFalse($a['resolver']->state()->valid);
        self::assertTrue($b['resolver']->state()->valid, 'the host that stays authorised keeps Pro');
    }

    public function testAnExpiredStateIsAcceptedAsANewerAuthoritativeState(): void
    {
        $wire = $this->wire();
        $body = $this->factory->updateBody([], ['license_version' => 6, 'validation_status' => 'expired', 'license_lifetime' => false, 'license_expires_at' => time() - 10, 'free_available' => false]);

        self::assertSame(200, $this->post($wire, $body)->getStatusCode());
        $wire['resolver']->reset();
        self::assertFalse($wire['resolver']->state()->valid, 'no Pro, and no Free either without the signed fallback');
        self::assertSame(6, $wire['tombstone']->version(), 'the negative state is durable');
    }

    public function testALifetimeLicenceCanStillBeRevoked(): void
    {
        $wire = $this->wire(); // recordBytes('pro') is a lifetime record
        self::assertTrue(json_decode((string) $wire['store']->readRecord(), true)['license_lifetime']);

        $this->post($wire, $this->factory->updateBody([], ['license_version' => 6, 'validation_status' => 'revoked']));
        $wire['resolver']->reset();

        self::assertFalse($wire['resolver']->state()->valid);
    }

    public function testAProOnlyRevocationWithoutASignedFreeFallbackIsUnlicensed(): void
    {
        $wire = $this->wire();
        $this->post($wire, $this->factory->updateBody([], ['license_version' => 6, 'validation_status' => 'revoked', 'free_available' => false]));
        $wire['resolver']->reset();

        self::assertFalse($wire['resolver']->state()->valid, 'nothing is licensed');
        self::assertFalse($wire['resolver']->state()->isPaid());
    }

    // ---- no secrets in ordinary logs / responses --------------------------------------------------------------

    public function testNeitherTheLogNorTheResponseCarriesPacketMaterial(): void
    {
        $logger = new CapturingLogger();
        $wire = $this->factory->deliveryController($this->connection, $this->factory->recordBytes(['license_version' => 5]), $logger);
        $package = $this->factory->wire(['license_version' => 6]);
        $body = $this->factory->updateBody();
        $response = $this->post($wire, $body);

        $haystack = json_encode([$logger->records ?? [], (string) $response->getContent()]) ?: '';
        foreach ([$body['nonce'], $package['integrity']['signature'], $package['payload_b64'], 'CSS-TEST-0000-0000', md5($package['bytes'])] as $secret) {
            self::assertStringNotContainsString((string) $secret, $haystack);
        }
    }

    public function testAnUnreachableEndpointSurfaceIsAlwaysTheSameBareRefusal(): void
    {
        $wire = $this->wire();
        $responses = [
            $this->post($wire, $this->factory->updateBody(['project_slug' => 'x'])),
            $this->post($wire, $this->factory->updateBody(['action' => 'revoke'])),
            $this->post($wire, $this->factory->updateBody(), ['X-VT-Key-ID' => 'nope', 'X-VT-Request-ID' => 'req-00000001', 'X-VT-Timestamp' => (string) time(), 'X-VT-Nonce' => 'nonce-000000000001', 'X-VT-Signature' => 'x']),
        ];

        foreach ($responses as $response) {
            self::assertSame(401, $response->getStatusCode());
            self::assertSame('{"status":"unauthorized"}', (string) $response->getContent(), 'a refusal never says which check failed');
        }
    }
}
