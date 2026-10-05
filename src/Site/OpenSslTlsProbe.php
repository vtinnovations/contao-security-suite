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

namespace Vtinnovations\ContaoSecuritySuite\Site;

/** Small certificate-health probe; deliberately not a cipher-suite scanner. */
final class OpenSslTlsProbe implements TlsProbeInterface
{
    public function __construct(private readonly ?PublicHostPolicy $hostPolicy = null)
    {
    }

    public function probe(string $host): TlsProbeResult
    {
        $rawHost = trim($host);
        $host = ($this->hostPolicy ?? new PublicHostPolicy())->normalize($rawHost);
        if (null === $host || ($this->hostPolicy ?? new PublicHostPolicy())->isLocal($host)) {
            return new TlsProbeResult($rawHost, false, error: 'A configured public DNS hostname is required.');
        }

        $context = stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'verify_peer' => true,
            'verify_peer_name' => true,
            'peer_name' => $host,
            'allow_self_signed' => false,
        ]]);
        $error = '';
        $code = 0;
        $stream = @stream_socket_client('ssl://'.$host.':443', $code, $error, 4.0, STREAM_CLIENT_CONNECT, $context);
        if (false === $stream) {
            return new TlsProbeResult($host, false, error: '' !== $error ? mb_substr($error, 0, 255) : 'HTTPS/TLS connection failed.');
        }

        $params = stream_context_get_params($stream);
        fclose($stream);
        $certificate = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!\is_resource($certificate) && !\is_string($certificate)) {
            return new TlsProbeResult($host, false, error: 'The TLS peer did not provide a readable certificate.');
        }

        $parsed = openssl_x509_parse($certificate);
        if (false === $parsed) {
            return new TlsProbeResult($host, false, error: 'The TLS certificate could not be parsed.');
        }

        $expiresAt = isset($parsed['validTo_time_t']) ? (int) $parsed['validTo_time_t'] : null;
        $matches = function_exists('openssl_x509_check_host') && openssl_x509_check_host($certificate, $host);

        return new TlsProbeResult($host, true, $expiresAt, $matches);
    }
}
