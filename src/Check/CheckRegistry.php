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

namespace Vtinnovations\ContaoSecuritySuite\Check;

/**
 * The set of registered security checks. Later stages add checks by
 * implementing {@see SecurityCheck}; nothing else changes.
 */
final class CheckRegistry
{
    /** @var list<SecurityCheck> */
    private array $checks;

    /**
     * @param iterable<SecurityCheck> $checks
     */
    public function __construct(iterable $checks)
    {
        $this->checks = array_values(iterator_to_array($this->normalize($checks), false));
    }

    /**
     * @return list<SecurityCheck>
     */
    public function all(): array
    {
        return $this->checks;
    }

    public function count(): int
    {
        return \count($this->checks);
    }

    /**
     * The registered check with this stable key, or null. Used by the
     * remediation verifier to re-run a single check after a fix.
     */
    public function byKey(string $key): ?SecurityCheck
    {
        foreach ($this->checks as $check) {
            if ($check->key() === $key) {
                return $check;
            }
        }

        return null;
    }

    /**
     * The security domains at least one registered check covers.
     *
     * @return list<string>
     */
    public function coveredCategories(): array
    {
        $categories = [];

        foreach ($this->checks as $check) {
            $categories[$check->category()] = true;
        }

        return array_keys($categories);
    }

    /**
     * @param iterable<SecurityCheck> $checks
     *
     * @return \Generator<SecurityCheck>
     */
    private function normalize(iterable $checks): \Generator
    {
        $seen = [];

        foreach ($checks as $check) {
            $key = $check->key();

            if (isset($seen[$key])) {
                continue;
            }

            $seen[$key] = true;

            yield $check;
        }
    }
}
