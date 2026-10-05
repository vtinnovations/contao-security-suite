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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\NotificationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\RequestAbuseRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\ThreatIntelligenceRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class RetentionCleanupTest extends TestCase
{
    public function testAggregatedProtectionStateHasBoundedCleanup(): void
    {
        $connection = SqliteDatabase::create();
        $clock = new FrozenClock(new \DateTimeImmutable('2026-10-05 12:00:00'));
        $cutoff = new \DateTimeImmutable('2026-10-01 00:00:00');
        $old = $cutoff->modify('-1 hour')->getTimestamp();
        $fresh = $cutoff->modify('+1 hour')->getTimestamp();

        $connection->insert('tl_secsuite_request_window', ['tstamp' => $old, 'ip' => '192.0.2.1', 'action' => 'form', 'windowStart' => $old, 'hits' => 3, 'lastSeen' => $old]);
        $connection->insert('tl_secsuite_request_window', ['tstamp' => $fresh, 'ip' => '192.0.2.2', 'action' => 'form', 'windowStart' => $fresh, 'hits' => 3, 'lastSeen' => $fresh]);
        $connection->insert('tl_secsuite_notification', ['tstamp' => $old, 'alertKey' => 'old', 'lastSent' => $old, 'suppressed' => 0, 'lastSuppressed' => null]);
        $connection->insert('tl_secsuite_notification', ['tstamp' => $fresh, 'alertKey' => 'fresh', 'lastSent' => $fresh, 'suppressed' => 0, 'lastSuppressed' => null]);
        $connection->insert('tl_secsuite_external_block', ['tstamp' => $old, 'ip' => '192.0.2.3', 'provider' => 'cloudflare', 'operation' => 'block', 'status' => 'expired', 'externalId' => 'old-rule', 'expiresAt' => $old, 'reason' => 'old', 'attempts' => 1, 'lastError' => null, 'nextAttemptAt' => $old, 'updatedAt' => $old]);
        $connection->insert('tl_secsuite_external_block', ['tstamp' => $old, 'ip' => '192.0.2.4', 'provider' => 'cloudflare', 'operation' => 'block', 'status' => 'active', 'externalId' => 'active-rule', 'expiresAt' => null, 'reason' => 'keep', 'attempts' => 1, 'lastError' => null, 'nextAttemptAt' => $old, 'updatedAt' => $old]);
        $connection->insert('tl_secsuite_intelligence', ['tstamp' => $old, 'ip' => '192.0.2.5', 'provider' => 'abuseipdb', 'status' => 'ready', 'abuseConfidence' => 10, 'asn' => null, 'organisation' => null, 'country' => null, 'tor' => null, 'fetchedAt' => $old, 'expiresAt' => $old, 'updatedAt' => $old, 'lastError' => null]);
        $connection->insert('tl_secsuite_intelligence', ['tstamp' => $fresh, 'ip' => '192.0.2.6', 'provider' => 'abuseipdb', 'status' => 'pending', 'abuseConfidence' => null, 'asn' => null, 'organisation' => null, 'country' => null, 'tor' => null, 'fetchedAt' => 0, 'expiresAt' => 0, 'updatedAt' => $fresh, 'lastError' => null]);
        $connection->insert('tl_secsuite_source', ['tstamp' => $old, 'ip' => '192.0.2.7', 'firstSeen' => $old, 'lastSeen' => $old, 'riskScore' => 0, 'lastReason' => 'old harmless source']);
        $connection->insert('tl_secsuite_source', ['tstamp' => $old, 'ip' => '192.0.2.8', 'firstSeen' => $old, 'lastSeen' => $old, 'riskScore' => 40, 'lastReason' => 'keep risky history']);

        self::assertSame(1, (new RequestAbuseRepository($connection, $clock))->purgeOlderThan($cutoff));
        self::assertSame(1, (new NotificationRepository($connection, $clock))->purgeOlderThan($cutoff));
        self::assertSame(1, (new ExternalEnforcementRepository($connection, $clock))->purgeOlderThan($cutoff));
        self::assertSame(1, (new ThreatIntelligenceRepository($connection, $clock))->purgeOlderThan($cutoff));
        self::assertSame(1, (new SourceReputationRepository($connection, $clock, new ReputationScorer()))->purgeOlderThan($cutoff));
        self::assertSame(1, (int) $connection->fetchOne("SELECT COUNT(*) FROM tl_secsuite_external_block WHERE status = 'active'"));
        self::assertSame(1, (int) $connection->fetchOne("SELECT COUNT(*) FROM tl_secsuite_intelligence WHERE status = 'pending'"));
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_source'));
    }
}
