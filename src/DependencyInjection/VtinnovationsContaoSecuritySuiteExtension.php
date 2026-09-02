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

namespace Vtinnovations\ContaoSecuritySuite\DependencyInjection;

use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Extension\PrependExtensionInterface;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;
use Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors;

/**
 * Loads the bundle services and registers its dedicated logging channel.
 *
 * It also assembles the verification material this release is pinned to. The material lives here
 * rather than beside the code that uses it: reassembly happens once, at container build time, and
 * the result is a container parameter like any other. Splitting it also keeps a single readable
 * public-key literal out of the shipped artefact. The reassembled bytes are checked against their
 * approved SHA-256 fingerprint and the container build fails if they do not match, so an artefact
 * can never ship with an empty, truncated or placeholder set.
 *
 * @internal this class is not a supported extension point
 */
class VtinnovationsContaoSecuritySuiteExtension extends Extension implements PrependExtensionInterface
{
    /** Operational events of the Security Suite. */
    public const CHANNEL = 'contao_security_suite';

    /**
     * Approved public verification material, in reversed fragments — the shared V-T.ONE 2026a
     * signing policy. `id` is the selector the vendor names in a packet; the second selector is the
     * same key's SHA-256 fingerprint prefix, which earlier packets used as the id. Public keys
     * only: the private counterpart never leaves vendor infrastructure.
     */
    private const ANCHORS = [
        [
            'id'          => 'vtone-2026a',
            'aliases'     => ['edcd614e70c59ce0'],
            'algorithm'   => 'ed25519',
            'fragments'   => ['F66+mgllq', '86O3JFBVU', 'd73b8GFCI', '+1rfMj9+R', '=EgySp/4'],
            'fingerprint' => 'edcd614e70c59ce092ee08b2541b2aa226598dcf721e3ef36e8bfd7a6ea38316',
            'purposes'    => [ReleaseAnchors::PURPOSE_RECORD, ReleaseAnchors::PURPOSE_ENVELOPE, ReleaseAnchors::PURPOSE_REQUEST],
            'from'        => 0,
            'until'       => null,
        ],
    ];

    /**
     * Default retention window for persisted security events, in days. Kept as a
     * parameter so a later Settings screen can make it configurable without
     * touching call sites (see {@see \Vtinnovations\ContaoSecuritySuite\Persistence\RetentionPolicy}).
     */
    public const DEFAULT_EVENT_RETENTION_DAYS = 90;

    public function getAlias(): string
    {
        return 'contao_security_suite';
    }

    public function load(array $configs, ContainerBuilder $container): void
    {
        if (!$container->hasParameter('contao_security_suite.event_retention_days')) {
            $container->setParameter('contao_security_suite.event_retention_days', self::DEFAULT_EVENT_RETENTION_DAYS);
        }

        $container->setParameter('contao_security_suite.release_anchors', $this->anchors());

        $loader = new YamlFileLoader(
            $container,
            new FileLocator(__DIR__.'/../Resources/config'),
        );

        $loader->load('services.yaml');
    }

    /**
     * @return list<array{id: string, aliases: list<string>, algorithm: string, key: string,
     *                    fingerprint: string, purposes: list<string>, from: int, until: int|null}>
     */
    private function anchors(): array
    {
        $anchors = [];

        foreach (self::ANCHORS as $anchor) {
            $encoded = implode('', array_map(strrev(...), $anchor['fragments']));
            $raw = base64_decode($encoded, true);

            if (false === $raw || !hash_equals(hash('sha256', $raw), $anchor['fingerprint'])) {
                throw new \LogicException(sprintf(
                    'Contao Security Suite: verification material for "%s" did not reassemble to its approved fingerprint.',
                    $anchor['id'],
                ));
            }

            unset($anchor['fragments']);
            $anchors[] = ['key' => $encoded] + $anchor;
        }

        if ([] === $anchors) {
            throw new \LogicException('Contao Security Suite: no verification material is pinned in this build.');
        }

        return $anchors;
    }

    public function prepend(ContainerBuilder $container): void
    {
        try {
            $bundles = $container->getParameter('kernel.bundles');
        } catch (\Throwable) {
            return;
        }

        if (!\is_array($bundles) || !isset($bundles['MonologBundle'])) {
            return;
        }

        $container->prependExtensionConfig('monolog', [
            'channels' => [self::CHANNEL],
        ]);
    }
}
