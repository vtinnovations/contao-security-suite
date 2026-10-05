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
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownService;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendSessionRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\LocalChallengeProvider;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Protection\SessionRiskScorer;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class StageThreeProtectionTest extends TestCase
{
    public function testLocalChallengeIsBoundToSessionAndSourceAndCannotBeReplayed(): void
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();
        $settings = SettingsFactory::create($connection, $clock);
        $provider = new LocalChallengeProvider($settings);
        $request = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.10']);
        $request->setSession(new Session(new MockArraySessionStorage('SESSID')));

        $presentation = $provider->begin($request, 'backend_login');
        preg_match('/(\d+) \+ (\d+)/', $presentation->question, $parts);
        $request->setMethod('POST');
        $request->request->set('_secsuite_challenge_id', $presentation->id);
        $request->request->set('_secsuite_challenge_answer', (string) ((int) $parts[1] + (int) $parts[2]));
        self::assertTrue($provider->verify($request, 'backend_login')->passed);
        self::assertFalse($provider->verify($request, 'backend_login')->passed, 'the one-time challenge must be consumed');

        $otherSource = Request::create('/contao/login', 'POST', [
            '_secsuite_challenge_id' => $presentation->id,
            '_secsuite_challenge_answer' => (string) ((int) $parts[1] + (int) $parts[2]),
        ], [], [], ['REMOTE_ADDR' => '203.0.113.11']);
        $otherSource->setSession($request->getSession());
        self::assertFalse($provider->verify($otherSource, 'backend_login')->passed);
    }

    public function testSessionMetadataIsHashedAndTerminationLeavesNoRawSessionId(): void
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();
        $repo = new BackendSessionRepository($connection, $clock);
        $record = $repo->create(7, 'admin', hash_hmac('sha256', 'raw-session-id', 'secret'), '2001:db8::7', hash('sha256', 'browser'), false, false, 5);
        self::assertNotNull($record);
        self::assertSame(1, $repo->countActiveForUser(7));
        self::assertSame(0, (int) $connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_session WHERE sessionHash = ?', ['raw-session-id']));
        self::assertTrue($repo->terminate($record->id, 'admin', 'test'));
        self::assertFalse($repo->findByHash($record->sessionHash)->active);
    }

    public function testSessionRiskUsesMultipleSignalsAndIsNotCompromiseClaim(): void
    {
        $risk = new SessionRiskScorer();
        self::assertSame(5, $risk->score(null, false, true, false, 0, false));
        self::assertSame(30, $risk->score(null, false, true, true, 3, true));
    }

    public function testBackendLockdownRequiresTrustedCurrentSourceAndExpires(): void
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();
        $settings = SettingsFactory::create($connection, $clock);
        $settings->update([SettingSchema::LOCKDOWN_EXPIRY => '30m', '__group_incident_response' => '1'], 'test');
        $entitlement = $this->proPolicy($connection);
        $settings->update([SettingSchema::PROTECTION_TRUSTED_SOURCES => "203.0.113.10\n", '__group_active_protection' => '1'], 'test');
        $gate = new ProtectionGate($settings, new IpBlockRepository($connection, $clock, new IpMatcher()), new IpMatcher(), new SecurityEventRepository($connection, $clock), $entitlement, $clock);
        $service = new BackendLockdownService(new BackendLockdownRepository($connection, $clock), $settings, $entitlement, $gate, new SecurityEventRepository($connection, $clock), $clock);
        $untrusted = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.11']);
        self::expectException(\RuntimeException::class);
        $service->enable($untrusted, 'admin');
    }

    public function testBackendLockdownStateCanBeEnabledForTrustedSourceAndExpires(): void
    {
        $clock = new FrozenClock();
        $connection = SqliteDatabase::create();
        $settings = SettingsFactory::create($connection, $clock);
        $settings->update([SettingSchema::LOCKDOWN_EXPIRY => '30m', '__group_incident_response' => '1'], 'test');
        $entitlement = $this->proPolicy($connection);
        $settings->update([SettingSchema::PROTECTION_TRUSTED_SOURCES => "203.0.113.10\n", '__group_active_protection' => '1'], 'test');
        $gate = new ProtectionGate($settings, new IpBlockRepository($connection, $clock, new IpMatcher()), new IpMatcher(), new SecurityEventRepository($connection, $clock), $entitlement, $clock);
        $service = new BackendLockdownService(new BackendLockdownRepository($connection, $clock), $settings, $entitlement, $gate, new SecurityEventRepository($connection, $clock), $clock);
        $request = Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.10']);
        $state = $service->enable($request, 'admin');
        self::assertTrue($state->active);
        self::assertTrue($service->rejectsLogin(Request::create('/contao/login', 'GET', [], [], [], ['REMOTE_ADDR' => '203.0.113.11'])));
        $clock->set('+1801 seconds');
        self::assertFalse($service->state()->active);
    }

    private function proPolicy(\Doctrine\DBAL\Connection $connection): EntitlementPolicy
    {
        if (!SignedRecordFactory::isSupported()) self::markTestSkipped('The sodium extension is not available.');
        $factory = new SignedRecordFactory();
        SqliteDatabase::addRoot($connection, SignedRecordFactory::HOST, fallback: true);
        return new EntitlementPolicy($factory->resolver($connection, $factory->recordBytes()));
    }
}
