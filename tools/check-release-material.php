<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 *
 * Fails a release build whose pinned licence-verification key ring is missing,
 * unusable or no longer reassembles the approved bytes. The ring is a trust
 * anchor: this check is what stands between a distributable artefact and a build
 * that can verify nothing. It writes nothing and contacts nothing.
 *
 * Usage: php tools/check-release-material.php
 */

declare(strict_types=1);

use Symfony\Component\DependencyInjection\ContainerBuilder;
use Vtinnovations\ContaoSecuritySuite\DependencyInjection\VtinnovationsContaoSecuritySuiteExtension;
use Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors;

$root = \dirname(__DIR__);
require $root.'/vendor/autoload.php';

$errors = [];

if (!\extension_loaded('sodium')) {
    $errors[] = 'The build host has no sodium extension; a release built here could not verify an Ed25519 signature.';
}

try {
    $container = new ContainerBuilder();
    (new VtinnovationsContaoSecuritySuiteExtension())->load([], $container);
    $declared = $container->getParameter('contao_security_suite.release_anchors');
} catch (\Throwable $exception) {
    fwrite(STDERR, 'Release material check failed: '.$exception->getMessage().PHP_EOL);
    exit(1);
}

if (!\is_array($declared) || [] === $declared) {
    $errors[] = 'No verification material is pinned. A release build must pin the public keys first.';
}

$anchors = new ReleaseAnchors(\is_array($declared) ? $declared : []);

if ($anchors->isEmpty()) {
    $errors[] = 'The pinned material did not survive structural validation (wrong length, bad Base64, unknown scheme or fingerprint mismatch).';
}

$usableIds = $anchors->ids();

foreach (['record', 'envelope', 'request'] as $purpose) {
    if (null === $anchors->find('vtone-2026a', 'ed25519', $purpose)) {
        $errors[] = sprintf('The active key "vtone-2026a" is not usable for the "%s" purpose.', $purpose);
    }
}

$source = (string) file_get_contents($root.'/src/DependencyInjection/VtinnovationsContaoSecuritySuiteExtension.php');

foreach (['PRIVATE KEY', 'sodium_crypto_sign_secretkey', 'BEGIN OPENSSH', 'BEGIN RSA'] as $forbidden) {
    if (str_contains($source, $forbidden)) {
        $errors[] = 'Private key material must never be part of the distributed product: '.$forbidden;
    }
}

if ([] !== $errors) {
    fwrite(STDERR, implode(PHP_EOL, $errors).PHP_EOL);
    exit(1);
}

fwrite(STDOUT, sprintf(
    "Release material check passed: %d pinned key(s) [%s].\n",
    \count($usableIds),
    implode(', ', $usableIds),
));
