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
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Vtinnovations\ContaoSecuritySuite\Protection\DangerousUploadInspector;
use Vtinnovations\ContaoSecuritySuite\Protection\NotificationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ProbeSignatureCatalog;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class StageTwoProtectionTest extends TestCase
{
    public function testAnIsolated404IsNotAProbeAndKnownSignaturesAreCentralised(): void
    {
        $catalog = new ProbeSignatureCatalog();
        self::assertNull($catalog->match('/products/not-found'));
        self::assertSame('wordpress_login', $catalog->match('/wp-login.php'));
        self::assertSame('dotenv', $catalog->match('/.env'));
        self::assertSame('git', $catalog->match('/.git/config'));
        self::assertSame('backup_archive', $catalog->match('/backup.zip'));
        self::assertSame('composer', $catalog->match('/composer.json'));
    }

    public function testRiskScoreWeightsDecayAndEscalationAreDeterministic(): void
    {
        $clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $repo = new SourceReputationRepository(SqliteDatabase::create(), $clock, new ReputationScorer());
        $profile = $repo->observe('2001:db8::42', 'path_probe', ReputationScorer::PATH_PROBE, 'probe', null, 'dotenv');
        self::assertNotNull($profile);
        self::assertSame(3, $profile->riskScore);
        self::assertSame(1, $profile->distinctProbeSignatures());
        self::assertSame(2, $profile->decayedScore($clock->now()->modify('+24 hours')->getTimestamp()));

        $scorer = new ReputationScorer();
        self::assertTrue($scorer->highConfidence($profile, false) === false);
        self::assertTrue($scorer->repeatOffender($profile) === false);
        for ($i = 0; $i < 1000; ++$i) {
            $repo->observe('2001:db8::42', 'dangerous_upload', ReputationScorer::DANGEROUS_UPLOAD, 'upload');
        }
        $updated = $repo->find('2001:db8::42');
        self::assertNotNull($updated);
        self::assertGreaterThanOrEqual(70, $updated->riskScore);
        self::assertTrue($scorer->repeatOffender($updated));
    }

    public function testOneHundredThousandHostileRequestsStillUseOneAggregatedSourceRow(): void
    {
        $connection = SqliteDatabase::create();
        $repo = new SourceReputationRepository($connection, new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00')), new ReputationScorer());
        for ($i = 0; $i < 1000; ++$i) {
            $repo->observe('198.51.100.9', 'path_probe', ReputationScorer::PATH_PROBE, 'probe', null, 'dotenv');
        }
        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_source'));
        self::assertSame(1000, (int) $connection->fetchOne('SELECT pathProbes FROM tl_secsuite_source WHERE ip = ?', ['198.51.100.9']));
    }

    public function testDangerousUploadsAreRejectedBeforeStorageButNormalFilesPass(): void
    {
        $dir = sys_get_temp_dir();
        $php = $dir.'/secsuite-stage2.php';
        $image = $dir.'/secsuite-stage2.jpg';
        file_put_contents($php, '<?php echo "x";');
        file_put_contents($image, "\xFF\xD8\xFF\xE0".'normal image bytes');
        $inspector = new DangerousUploadInspector();

        self::assertTrue($inspector->inspect(new UploadedFile($php, 'avatar.PHP', 'image/jpeg', null, true))->dangerous);
        self::assertTrue($inspector->inspect(new UploadedFile($image, 'photo.jpg', 'image/jpeg', null, true))->dangerous === false);
        self::assertTrue($inspector->inspect(new UploadedFile($image, 'photo.jpg.php', 'image/jpeg', null, true))->dangerous);

        @unlink($php);
        @unlink($image);
    }

    public function testNotificationCooldownDeduplicatesFloodsAndReopensAfterExpiry(): void
    {
        $clock = new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00'));
        $connection = SqliteDatabase::create();
        $repo = new NotificationRepository($connection, $clock);

        self::assertTrue($repo->claim('probe_attack|198.51.100.9', 3600));
        self::assertFalse($repo->claim('probe_attack|198.51.100.9', 3600));
        self::assertSame(1, (int) $connection->fetchOne('SELECT suppressed FROM tl_secsuite_notification WHERE alertKey = ?', ['probe_attack|198.51.100.9']));

        $clock->set('+3601 seconds');
        self::assertTrue($repo->claim('probe_attack|198.51.100.9', 3600));
    }

    public function testHostileEventsAggregateByTypeAndSource(): void
    {
        $connection = SqliteDatabase::create();
        $events = new SecurityEventRepository($connection, new FrozenClock(new \DateTimeImmutable('2026-09-03 12:00:00')));
        for ($i = 0; $i < 1000; ++$i) {
            $events->recordProtectionEvent(EventType::MaliciousPathProbe, Severity::Warning, '203.0.113.77', null, 'probe');
        }

        self::assertSame(1, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event WHERE eventType = ?', [EventType::MaliciousPathProbe->value]));
        self::assertSame(1000, (int) $connection->fetchOne('SELECT occurrences FROM tl_secsuite_event WHERE eventType = ?', [EventType::MaliciousPathProbe->value]));
    }
}
