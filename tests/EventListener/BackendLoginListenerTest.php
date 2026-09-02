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

namespace Vtinnovations\ContaoSecuritySuite\Tests\EventListener;

use Contao\BackendUser;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Vtinnovations\ContaoSecuritySuite\EventListener\BackendLoginListener;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class BackendLoginListenerTest extends TestCase
{
    private Connection $connection;
    private SecurityEventRepository $events;
    private BackendLoginListener $listener;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $clock = new FrozenClock();
        $this->events = new SecurityEventRepository($this->connection, $clock);
        $this->listener = new BackendLoginListener($this->events, new BackendUserLookup($this->connection));
    }

    private function request(): Request
    {
        $request = Request::create('/contao', 'POST', ['username' => 'formname']);
        $request->server->set('REMOTE_ADDR', '203.0.113.7');
        $request->headers->set('User-Agent', 'Mozilla/5.0');

        return $request;
    }

    private function failureEvent(\Throwable $exception, ?Passport $passport, string $firewall = 'contao_backend'): LoginFailureEvent
    {
        return new LoginFailureEvent(
            $exception instanceof \Symfony\Component\Security\Core\Exception\AuthenticationException ? $exception : new BadCredentialsException(),
            $this->createStub(AuthenticatorInterface::class),
            $this->request(),
            null,
            $firewall,
            $passport,
        );
    }

    public function testFailedBackendLoginAgainstAnExistingAdminIsRecordedWithFlags(): void
    {
        SqliteDatabase::addUser($this->connection, 'boss', admin: true);

        $passport = new SelfValidatingPassport(new UserBadge('boss'));
        $this->listener->onLoginFailure($this->failureEvent(new BadCredentialsException(), $passport));

        $row = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_event');
        self::assertSame('login_failed', $row['eventType']);
        self::assertSame('failure', $row['outcome']);
        self::assertSame('boss', $row['username']);
        self::assertSame(1, (int) $row['targetExists']);
        self::assertSame(1, (int) $row['targetIsAdmin']);
        self::assertSame('203.0.113.7', $row['ip']);
        self::assertSame('Mozilla/5.0', $row['userAgent']);
    }

    public function testFailedLoginForANonExistentUserIsRecordedAsNotExisting(): void
    {
        $exception = new UserNotFoundException();
        $exception->setUserIdentifier('ghost');

        $this->listener->onLoginFailure($this->failureEvent($exception, null));

        $row = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_event');
        self::assertSame('ghost', $row['username']);
        self::assertSame(0, (int) $row['targetExists']);
    }

    public function testFrontendFirewallFailuresAreIgnored(): void
    {
        $this->listener->onLoginFailure($this->failureEvent(new BadCredentialsException(), new SelfValidatingPassport(new UserBadge('member')), 'contao_frontend'));

        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
    }

    public function testTheSubmittedPasswordIsNeverStored(): void
    {
        $request = Request::create('/contao', 'POST', ['username' => 'admin', 'password' => 'hunter2']);
        $event = new LoginFailureEvent(new BadCredentialsException(), $this->createStub(AuthenticatorInterface::class), $request, null, 'contao_backend', new SelfValidatingPassport(new UserBadge('admin')));

        $this->listener->onLoginFailure($event);

        $dump = json_encode($this->connection->fetchAllAssociative('SELECT * FROM tl_secsuite_event'));
        self::assertStringNotContainsString('hunter2', (string) $dump);
    }

    public function testSuccessfulBackendLoginIsRecordedOnce(): void
    {
        $user = $this->backendUser(9, 'admin', true);
        $token = $this->createStub(TokenInterface::class);

        $this->listener->onLoginSuccess(new LoginSuccessEvent(
            $this->createStub(AuthenticatorInterface::class),
            new SelfValidatingPassport(new UserBadge('admin', static fn () => $user)),
            $token,
            $this->request(),
            null,
            'contao_backend',
        ));

        $row = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_event');
        self::assertSame('login_succeeded', $row['eventType']);
        self::assertSame('success', $row['outcome']);
        self::assertSame(9, (int) $row['userId']);
        self::assertSame(1, (int) $row['targetIsAdmin']);
    }

    public function testADatabaseErrorInRecordingNeverPropagates(): void
    {
        $this->connection->executeStatement('DROP TABLE tl_secsuite_event');

        // Must not throw.
        $this->listener->onLoginFailure($this->failureEvent(new BadCredentialsException(), new SelfValidatingPassport(new UserBadge('admin'))));
        $this->addToAssertionCount(1);
    }

    private function backendUser(int $id, string $username, bool $admin): BackendUser
    {
        $user = (new \ReflectionClass(BackendUser::class))->newInstanceWithoutConstructor();
        $user->id = $id;
        $user->username = $username;
        $user->admin = $admin;

        return $user;
    }
}
