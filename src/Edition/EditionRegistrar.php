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

namespace Vtinnovations\ContaoSecuritySuite\Edition;

use Vtinnovations\ContaoSecuritySuite\Persistence\EditionNotes;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionRecordStore;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone;
use Vtinnovations\ContaoSecuritySuite\Persistence\ExchangeJournal;
use Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors;
use Vtinnovations\ContaoSecuritySuite\Security\SealedPackageReader;
use Vtinnovations\ContaoSecuritySuite\Site\HostInventory;

/**
 * Everything that can change the stored record: activation, administrator refresh, removal, and the
 * vendor-initiated delivery.
 *
 * All of them run the same chain, and the order is the whole point — fetch or receive, prove the
 * delivery, prove the terms, prove they hold *here*, and only then write:
 *
 *   VendorExchange       → talks to the vendor, judges nothing
 *   SealedPackageReader  → seal signature, then exact-byte MD5; returns the bytes to store
 *   EditionResolver      → record signature, product, schema, host set, term
 *   EditionRecordStore   → atomic activation of those exact bytes and their seal, with rollback
 *
 * A failure at any step leaves the installed record untouched. The one exception is an authenticated
 * denial, which clears it — that is the vendor saying this installation is no longer entitled, which
 * is a different thing from being unable to ask.
 */
final class EditionRegistrar
{
    /** Activated or refreshed. `tier` says which tier resulted. */
    public const OK = 'ok';

    /** No key entered and none stored. */
    public const NO_KEY = 'no_key';

    /** This installation declares no domain a record could be matched against. */
    public const NO_DOMAIN = 'no_domain';

    /** This build ships no verification material, so nothing can be judged. */
    public const NO_ANCHORS = 'no_anchors';

    /** Could not reach or read the vendor. The installed record is kept. */
    public const UNAVAILABLE = 'unavailable';

    /** The vendor answered and refused. Any installed record is cleared. */
    public const DENIED = 'denied';

    /** The vendor answered, but the packet did not hold up here. The installed record is kept. */
    public const REJECTED = 'rejected';

    /** Everything verified, but the record could not be activated on disk. */
    public const STORE_FAILED = 'store_failed';

    public function __construct(
        private readonly VendorExchange $exchange,
        private readonly SealedPackageReader $reader,
        private readonly EditionResolver $resolver,
        private readonly EditionRecordStore $store,
        private readonly EditionNotes $notes,
        private readonly ExchangeJournal $journal,
        private readonly HostInventory $hosts,
        private readonly ReleaseAnchors $anchors,
        private readonly EditionTombstone $tombstone,
    ) {
    }

    /**
     * First activation with a newly entered key.
     *
     * @return array{status: string, tier: string}
     */
    public function activate(string $key): array
    {
        $key = trim($key);

        if ('' === $key) {
            return $this->result(self::NO_KEY);
        }

        return $this->fetch($key, VendorExchange::ACTION_ACTIVATE);
    }

    /**
     * Administrator refresh: re-ask with the stored key, or with a replacement the administrator
     * typed, sending the version currently held so the vendor can see what is running here.
     *
     * @return array{status: string, tier: string}
     */
    public function refresh(string $replacementKey = ''): array
    {
        $replacementKey = trim($replacementKey);
        $key            = '' !== $replacementKey ? $replacementKey : $this->resolver->authenticatedKey();

        if ('' === $key) {
            return $this->result(self::NO_KEY);
        }

        return $this->fetch($key, VendorExchange::ACTION_REFRESH, $this->resolver->authenticatedVersion());
    }

    /** Removes the record, its seal and the bookkeeping beside it. */
    public function remove(): void
    {
        $this->store->clear();
        $this->notes->clear();
        $this->resolver->reset();
    }

    /**
     * Applies an already authenticated vendor delivery.
     *
     * The caller has proven the *request*; this proves the *package*. Authenticity and entitlement
     * are separate: a signed `revoked` or `expired` state is authentic and is applied as an
     * authoritative transition — it is never rejected as an unverified packet. Only a state that is
     * neither a valid grant nor an authentic negative is refused.
     *
     * Everything is judged against the highest version ever accepted here, grant or revocation, so
     * replaying an older revision cannot stage a downgrade or undo a revocation.
     *
     * @param array<string, mixed> $data
     *
     * @return array{status: string, code: int, version: int}
     */
    public function applyDelivery(array $data, string $requestId, string $nonce, string $bodyHash): array
    {
        $installed = $this->resolver->highestAcceptedVersion();
        $domain    = $this->hosts->normalize((string) ($data['domain'] ?? ''));

        if (null === $domain) {
            return $this->deliveryResult('unauthorized', 401, $installed);
        }

        $seal  = \is_array($data['integrity'] ?? null) ? $data['integrity'] : [];
        $bytes = $this->reader->open((string) ($data['license_payload_b64'] ?? ''), $seal);

        if (null === $bytes) {
            return $this->deliveryResult('unauthorized', 401, $installed);
        }

        $state = $this->resolver->evaluateAuthoritative($bytes, $domain);

        if ((!$state->valid && !$state->authentic) || $state->version < 1) {
            return $this->deliveryResult('unauthorized', 401, $installed);
        }

        if ($state->version <= $installed) {
            return $this->deliveryResult('rejected', 409, $installed);
        }

        return $state->valid
            ? $this->applyPositiveDelivery($bytes, $seal, $domain, $state, $requestId, $nonce, $bodyHash, $installed)
            : $this->applyNegativeDelivery($bytes, $seal, $domain, $state, $requestId, $nonce, $bodyHash, $installed);
    }

    /**
     * @param array<string, mixed> $seal
     *
     * @return array{status: string, code: int, version: int}
     */
    private function applyPositiveDelivery(string $bytes, array $seal, string $domain, EditionState $state, string $requestId, string $nonce, string $bodyHash, int $installed): array
    {
        if (!$this->activateBytes($bytes, $seal, fn (string $candidate): bool => $this->resolver->evaluate($candidate, $domain)->valid)) {
            return $this->deliveryResult('error', 500, $installed);
        }

        // Advance the rollback floor: from now on nothing at or below this version can be applied.
        $this->tombstone->remember($state->version, 'valid', $domain);
        $this->notes->recordVerification($state->package);
        $this->journal->remember($requestId, $nonce, $bodyHash, $state->version);

        return $this->deliveryResult('updated', 200, $state->version);
    }

    /**
     * A cryptographically authentic negative entitlement — a revocation (usually one half of a
     * domain transfer) or a signed expiry. The tombstone is written first so the withdrawal survives
     * even if the record file itself cannot be rewritten, and survives an administrator restoring an
     * older, historically valid `record.json` from a backup.
     *
     * @param array<string, mixed> $seal
     *
     * @return array{status: string, code: int, version: int}
     */
    private function applyNegativeDelivery(string $bytes, array $seal, string $domain, EditionState $state, string $requestId, string $nonce, string $bodyHash, int $installed): array
    {
        $status = EditionState::REVOKED === $state->reason ? 'revoked' : 'expired';

        if (!$this->tombstone->remember($state->version, $status, $domain, $bytes, [] !== $seal ? $seal : null)) {
            return $this->deliveryResult('error', 500, $installed);
        }

        // Replace the stored record with the signed negative state so the offline resolver and the
        // administrator panel reflect it directly. A write failure here is not fatal — the tombstone
        // already fails the entitlement closed.
        $this->activateBytes($bytes, $seal, fn (string $candidate): bool => $this->resolver->evaluateAuthoritative($candidate, $domain)->authentic);

        // No "recently verified" halo on a withdrawal: the background refresh should re-check.
        $this->notes->invalidate();
        $this->journal->remember($requestId, $nonce, $bodyHash, $state->version);

        return $this->deliveryResult('updated', 200, $state->version);
    }

    /**
     * @return array{status: string, code: int, version: int}
     */
    private function deliveryResult(string $status, int $code, int $version): array
    {
        return ['status' => $status, 'code' => $code, 'version' => $version];
    }

    /**
     * @return array{status: string, tier: string}
     */
    private function fetch(string $key, string $action, int $currentVersion = 0): array
    {
        if ($this->anchors->isEmpty()) {
            return $this->result(self::NO_ANCHORS);
        }

        $domain = $this->hosts->verificationDomain();

        // Asking with a host this installation does not declare would only earn a refusal; saying so
        // here tells the administrator the actual problem — no domain is configured on any root page.
        if (null === $domain) {
            return $this->result(self::NO_DOMAIN);
        }

        $response = $this->exchange->exchange($key, $domain, $action, $currentVersion ?: null);

        if (VendorExchange::DENIED === $response['category']) {
            // The vendor answered and said no. Drop the record it no longer backs.
            $this->remove();

            return $this->result(self::DENIED);
        }

        if (VendorExchange::OK !== $response['category']) {
            // Could not ask. Keep whatever is installed — an outage must not lock a paying customer
            // out of their own backend.
            return $this->result(self::UNAVAILABLE);
        }

        $bytes = $this->reader->open($response['payload_b64'], $response['seal']);

        if (null === $bytes) {
            return $this->result(self::REJECTED);
        }

        // Judged against the domain that was asked for, before it is written: a record that would
        // not pass on the next request must never replace one that does.
        $state = $this->resolver->evaluate($bytes, $domain);

        if (!$state->valid) {
            return $this->result(self::REJECTED);
        }

        // A refresh may keep the version (nothing changed) but must never move it backwards — past
        // the record it holds or past any revocation already recorded here.
        if ($state->version < max($currentVersion, $this->tombstone->version())) {
            return $this->result(self::REJECTED);
        }

        if (!$this->activateBytes($bytes, $response['seal'], fn (string $candidate): bool => $this->resolver->evaluate($candidate, $domain)->valid)) {
            return $this->result(self::STORE_FAILED);
        }

        $this->tombstone->remember($state->version, 'valid', $domain);
        $this->notes->recordVerification($state->package);

        return $this->result(self::OK, $state->tier);
    }

    /**
     * @param array<string, mixed>|mixed $seal
     * @param callable(string): bool     $verify what "acceptable on disk" means — a valid grant for
     *                                           a positive activation, an authentic state for a
     *                                           delivered negative one
     */
    private function activateBytes(string $bytes, mixed $seal, callable $verify): bool
    {
        $applied = $this->store->replace(
            $bytes,
            \is_array($seal) && [] !== $seal ? $seal : null,
            // Re-judged from what actually landed on disk, both before and after activation. The
            // store rolls back to the previous pair if this ever says no.
            $verify,
        );

        // Whatever happened, the memoised result describes the previous file.
        $this->resolver->reset();

        return $applied;
    }

    /**
     * @return array{status: string, tier: string}
     */
    private function result(string $status, string $tier = ''): array
    {
        if (self::OK !== $status && self::NO_KEY !== $status) {
            // A failed attempt must not leave a "recently verified" mark behind, or the background
            // re-check would wait a day before trying again.
            $this->notes->invalidate();
        }

        return ['status' => $status, 'tier' => $tier];
    }
}
