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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Vtinnovations\ContaoSecuritySuite\Edition\EditionProfile;

/**
 * The durable rollback floor beside the signed record.
 *
 * It remembers the highest authoritative licence version this installation has ever accepted and
 * the status that version carried. Push delivery of a revocation, or an administrator restoring an
 * older `record.json` from a backup, cannot undo it: a stored negative status at version N means
 * every signed state at version ≤ N is still a revocation here, and only a genuinely newer signed
 * state can lift it.
 *
 * For a negative status the full signed negative record and its seal are kept as well, so the
 * resolver can re-verify the tombstone itself and a hand-edited file cannot quietly promote its own
 * status. The file lives in the private `var/` state directory; no path here is request-derived.
 *
 * This is not a substitute for the online refresh lease — a site owner can still delete the file —
 * but combined with the lease it closes the "restore an old licence" downgrade.
 */
final class EditionTombstone
{
    /** The statuses a tombstone may carry, mirroring the signed `validation_status` field. */
    private const STATUSES = ['valid', 'revoked', 'expired'];

    private readonly string $dir;
    private readonly string $path;

    /** @var array<string, mixed>|null|false false = not yet loaded */
    private array|null|false $cache = false;

    public function __construct(string $projectDir)
    {
        $this->dir  = rtrim($projectDir, '/\\').'/var/contao_security_suite/state';
        $this->path = $this->dir.'/tombstone.json';
    }

    /**
     * The recorded floor, or null when there is none.
     *
     * @return array{version: int, status: string, domain: string, record: string|null, seal: array<string, mixed>|null}|null
     */
    public function current(): ?array
    {
        if (false === $this->cache) {
            $this->cache = $this->load();
        }

        return $this->cache;
    }

    /** The highest accepted authoritative version, or 0 when nothing is recorded. */
    public function version(): int
    {
        return (int) ($this->current()['version'] ?? 0);
    }

    /** The recorded status (`valid` / `revoked` / `expired`), or '' when nothing is recorded. */
    public function status(): string
    {
        return (string) ($this->current()['status'] ?? '');
    }

    /** Whether the recorded floor is an authoritative negative state. */
    public function isNegative(): bool
    {
        return \in_array($this->status(), ['revoked', 'expired'], true);
    }

    /**
     * Records an accepted authoritative state as the new floor.
     *
     * Monotonic: a lower version is always refused, and an equal version may not turn a negative
     * status back into a positive one. Returns true when the floor was advanced or re-affirmed.
     *
     * @param array<string, mixed>|null $seal        the integrity envelope, kept for a negative status
     * @param string|null               $recordBytes the exact signed negative record bytes
     */
    public function remember(int $version, string $status, string $domain, ?string $recordBytes = null, ?array $seal = null): bool
    {
        $status = strtolower(trim($status));

        if ($version < 1 || !\in_array($status, self::STATUSES, true)) {
            return false;
        }

        $lock = $this->lock();

        if (null === $lock) {
            return false;
        }

        try {
            $current = $this->load();
            $haveVersion = (int) ($current['version'] ?? 0);
            $haveStatus  = (string) ($current['status'] ?? '');

            if ($version < $haveVersion) {
                return false;
            }

            if ($version === $haveVersion
                && \in_array($haveStatus, ['revoked', 'expired'], true)
                && !\in_array($status, ['revoked', 'expired'], true)
            ) {
                return false;
            }

            $negative = \in_array($status, ['revoked', 'expired'], true);

            $entry = [
                'version'    => $version,
                'status'     => $status,
                'slug'       => EditionProfile::SLUG,
                'domain'     => $domain,
                'record_b64' => $negative && null !== $recordBytes ? base64_encode($recordBytes) : null,
                'seal'       => $negative && null !== $seal ? $seal : null,
                'at'         => time(),
            ];

            return $this->persist($entry);
        } finally {
            $this->unlock($lock);
        }
    }

    /** Removes the tombstone entirely. Deliberately not called by the ordinary "remove licence" flow. */
    public function clear(): void
    {
        $lock = $this->lock();

        if (is_file($this->path)) {
            @unlink($this->path);
        }

        $this->cache = null;

        if (null !== $lock) {
            $this->unlock($lock);
        }
    }

    /**
     * @return array{version: int, status: string, domain: string, record: string|null, seal: array<string, mixed>|null}|null
     */
    private function load(): ?array
    {
        if (!is_file($this->path)) {
            return null;
        }

        $json = file_get_contents($this->path);

        if (false === $json || '' === $json) {
            return null;
        }

        $data = json_decode($json, true);

        if (!\is_array($data)
            || EditionProfile::SLUG !== (string) ($data['slug'] ?? '')
            || (int) ($data['version'] ?? 0) < 1
            || !\in_array((string) ($data['status'] ?? ''), self::STATUSES, true)
        ) {
            return null;
        }

        $record = null;

        if (\is_string($data['record_b64'] ?? null) && '' !== $data['record_b64']) {
            $decoded = base64_decode($data['record_b64'], true);
            $record  = false === $decoded ? null : $decoded;
        }

        return [
            'version' => (int) $data['version'],
            'status'  => (string) $data['status'],
            'domain'  => (string) ($data['domain'] ?? ''),
            'record'  => $record,
            'seal'    => \is_array($data['seal'] ?? null) ? $data['seal'] : null,
        ];
    }

    /**
     * @param array<string, mixed> $entry
     */
    private function persist(array $entry): bool
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0750, true) && !is_dir($this->dir)) {
            return false;
        }

        $tmp = $this->path.'.tmp';

        if (false === file_put_contents($tmp, json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))) {
            return false;
        }

        @chmod($tmp, 0640);

        if (!@rename($tmp, $this->path)) {
            @unlink($tmp);

            return false;
        }

        $this->cache = false;

        return true;
    }

    /** @return resource|null */
    private function lock()
    {
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0750, true) && !is_dir($this->dir)) {
            return null;
        }

        $handle = @fopen($this->dir.'/.tombstone.lock', 'c');

        if (false === $handle || !flock($handle, LOCK_EX)) {
            if (false !== $handle) {
                fclose($handle);
            }

            return null;
        }

        return $handle;
    }

    /** @param resource $handle */
    private function unlock($handle): void
    {
        flock($handle, LOCK_UN);
        fclose($handle);
    }
}
