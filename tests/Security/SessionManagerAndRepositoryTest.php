<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PHPUnit\Framework\TestCase;

final class SessionManagerAndRepositoryTest extends TestCase
{
    /** @var array<string, string> */
    private static array $passwordHashCache = [];

    private InMemoryConnection $connection;
    private DatabaseUserRepository $users;
    private DatabaseRoleRepository $roles;
    private DatabaseSessionRepository $sessions;
    private FixedClock $clock;
    private SessionManager $manager;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();
        $this->users = new DatabaseUserRepository($this->connection);
        $this->roles = new DatabaseRoleRepository($this->connection);
        $this->sessions = new DatabaseSessionRepository($this->connection);
        $this->clock = new FixedClock(new DateTimeImmutable('2026-11-24T12:00:00+00:00', new DateTimeZone('UTC')));
        $this->manager = new SessionManager($this->sessions, $this->users, $this->clock);

        $this->roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $now = $this->clock->now();

        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: ['role-admin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $this->cachedPasswordHash('correct-horse-battery-staple'),
        ));

        $this->users->save(new User(
            id: 'usr-inactive',
            username: 'inactive',
            email: 'inactive@example.com',
            active: false,
            roleIds: ['role-admin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $this->cachedPasswordHash('inactive-pass'),
        ));

        $this->users->save(new User(
            id: 'usr-nopass',
            username: 'nopass',
            email: 'nopass@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: null,
        ));
    }

    public function testLoginPersistsSha256HashOnlyAndAuthenticateReturnsHumanActor(): void
    {
        $issued = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple');

        $plaintext = $issued->plaintextToken;
        self::assertSame(64, strlen($plaintext));
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $plaintext);
        self::assertStringStartsWith('sess_', $issued->session->id);
        self::assertSame('usr-alice', $issued->session->userId);
        self::assertSame(64, strlen($issued->session->csrfToken));
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $issued->session->csrfToken);
        self::assertNotSame($plaintext, $issued->session->csrfToken);
        self::assertSame(hash('sha256', $plaintext), $issued->session->tokenHash());
        self::assertSame($this->clock->now()->getTimestamp() + 28800, $issued->session->expiresAt->getTimestamp());
        self::assertNull($issued->session->revokedAt);
        self::assertNull($issued->session->lastSeenAt);

        // Plaintext session token must never appear in serialized session or DB row
        self::assertStringNotContainsString($plaintext, json_encode($issued->session, JSON_THROW_ON_ERROR));
        $rawRow = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('id', '=', $issued->session->id)
            ->first();
        self::assertNotNull($rawRow);
        self::assertSame(hash('sha256', $plaintext), $rawRow['token_hash']);
        self::assertStringNotContainsString($plaintext, json_encode($rawRow, JSON_THROW_ON_ERROR));

        // Authenticate at T+5m updates last_seen_at and builds Human AuthenticatedActor
        $seenAt = new DateTimeImmutable('2026-11-24T12:05:00+00:00', new DateTimeZone('UTC'));
        $this->clock->setNow($seenAt);

        $authenticated = $this->manager->authenticate($plaintext);
        self::assertSame($issued->session->id, $authenticated->session->id);
        self::assertSame('usr-alice', $authenticated->session->userId);
        self::assertSame($issued->session->csrfToken, $authenticated->session->csrfToken);
        self::assertNotNull($authenticated->session->lastSeenAt);
        self::assertSame($seenAt->getTimestamp(), $authenticated->session->lastSeenAt->getTimestamp());

        self::assertSame('usr-alice', $authenticated->actor->id());
        self::assertSame('alice', $authenticated->actor->displayName());
        self::assertSame('alice', $authenticated->actor->displayLabel());
        self::assertSame(ActorType::Human, $authenticated->actor->type());
        self::assertSame(['role-admin'], $authenticated->actor->roleIds());
        self::assertSame($issued->session->id, $authenticated->actor->sessionId());
        self::assertSame([], $authenticated->actor->scopes());
        self::assertNull($authenticated->actor->onBehalfOf());

        // Reload from DB confirms last_seen_at persisted
        $reloaded = $this->sessions->findById($issued->session->id);
        self::assertNotNull($reloaded);
        self::assertNotNull($reloaded->lastSeenAt);
        self::assertSame($seenAt->getTimestamp(), $reloaded->lastSeenAt->getTimestamp());
    }

    public function testLoginRejectsWrongPasswordUnknownUserInactiveUserAndMissingHashGenerically(): void
    {
        $cases = [
            ['alice', 'wrong-password'],
            ['alice', ''],
            ['unknown-user', 'correct-horse-battery-staple'],
            ['', 'correct-horse-battery-staple'],
            ['inactive', 'inactive-pass'],
            ['nopass', 'anything'],
            ['unknown-user', 'phrame-dummy-not-a-secret'],
        ];

        $messages = [];
        foreach ($cases as [$username, $password]) {
            try {
                $this->manager->loginWithPassword($username, $password);
                self::fail(sprintf('Expected AuthenticationException for username "%s".', $username));
            } catch (AuthenticationException $e) {
                self::assertNotInstanceOf(TokenExpiredException::class, $e);
                self::assertNotInstanceOf(TokenRevokedException::class, $e);
                self::assertStringNotContainsString($password !== '' ? $password : 'never-match', $e->getMessage());
                $messages[] = $e->getMessage();
            }
        }

        // All login failures return the exact same generic error message (no enumeration)
        self::assertCount(1, array_unique($messages));
    }

    public function testLoginRejectsNonPositiveTtl(): void
    {
        foreach ([0, -60] as $ttl) {
            try {
                $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple', $ttl);
                self::fail(sprintf('Expected UserException for TTL %d.', $ttl));
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }

        // TTL validation runs before credential verification (UserException, not AuthenticationException)
        try {
            $this->manager->loginWithPassword('unknown-user', 'wrong-password', 0);
            self::fail('Expected UserException before credential verification for non-positive TTL.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testAuthenticateRejectsExpiredSessionAtAndAfterBoundary(): void
    {
        $issued = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple', ttlSeconds: 3600);
        $expiresAt = new DateTimeImmutable('2026-11-24T13:00:00+00:00', new DateTimeZone('UTC'));
        self::assertSame($expiresAt->getTimestamp(), $issued->session->expiresAt->getTimestamp());

        // 1 second before expiry still succeeds
        $this->clock->setNow(new DateTimeImmutable('2026-11-24T12:59:59+00:00', new DateTimeZone('UTC')));
        $authenticated = $this->manager->authenticate($issued->plaintextToken);
        self::assertSame($issued->session->id, $authenticated->session->id);

        // Exact expiry timestamp rejects with TokenExpiredException
        $this->clock->setNow($expiresAt);
        try {
            $this->manager->authenticate($issued->plaintextToken);
            self::fail('Expected TokenExpiredException at exact expiry timestamp.');
        } catch (TokenExpiredException) {
            $this->addToAssertionCount(1);
        }

        // After expiry also rejects with TokenExpiredException
        $this->clock->setNow(new DateTimeImmutable('2026-11-24T13:01:00+00:00', new DateTimeZone('UTC')));
        $this->expectException(TokenExpiredException::class);
        $this->manager->authenticate($issued->plaintextToken);
    }

    public function testLogoutRevokesSessionAndIsIdempotent(): void
    {
        $issued = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple');

        $revokedAt = new DateTimeImmutable('2026-11-24T12:15:00+00:00', new DateTimeZone('UTC'));
        $this->clock->setNow($revokedAt);
        $this->manager->logout($issued->plaintextToken);

        // Calling logout again later does not fail and preserves original revokedAt
        $this->clock->setNow(new DateTimeImmutable('2026-11-24T12:30:00+00:00', new DateTimeZone('UTC')));
        $this->manager->logout($issued->plaintextToken);
        $this->manager->logout('unknown-session-token');
        $this->manager->logout('');

        $stored = $this->sessions->findById($issued->session->id);
        self::assertNotNull($stored);
        self::assertNotNull($stored->revokedAt);
        self::assertSame($revokedAt->getTimestamp(), $stored->revokedAt->getTimestamp());

        $this->expectException(TokenRevokedException::class);
        $this->manager->authenticate($issued->plaintextToken);
    }

    public function testAuthenticateRejectsInvalidTokensDeactivatedUserAndMissingUser(): void
    {
        $issued = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple');

        foreach (['', 'unknown-token', str_repeat('0', 64)] as $badToken) {
            try {
                $this->manager->authenticate($badToken);
                self::fail(sprintf('Expected AuthenticationException for token "%s".', $badToken));
            } catch (AuthenticationException $e) {
                self::assertNotInstanceOf(TokenExpiredException::class, $e);
                self::assertNotInstanceOf(TokenRevokedException::class, $e);
            }
        }

        // Deactivate alice after session creation -> authenticate must reject
        $alice = $this->users->findById('usr-alice');
        self::assertNotNull($alice);
        $this->users->save(new User(
            id: $alice->id,
            username: $alice->username,
            email: $alice->email,
            active: false,
            roleIds: $alice->roleIds,
            createdAt: $alice->createdAt,
            updatedAt: $this->clock->now(),
            passwordHash: $alice->passwordHash(),
        ));

        try {
            $this->manager->authenticate($issued->plaintextToken);
            self::fail('Expected AuthenticationException for deactivated user.');
        } catch (AuthenticationException $e) {
            self::assertNotInstanceOf(TokenExpiredException::class, $e);
            self::assertNotInstanceOf(TokenRevokedException::class, $e);
        }

        // Session referencing a non-existent user must also reject
        $orphanToken = str_repeat('b', 64);
        $orphanHash = hash('sha256', $orphanToken);
        $this->sessions->save(new UserSession(
            id: 'sess-orphan',
            userId: 'usr-does-not-exist',
            csrfToken: str_repeat('c', 64),
            expiresAt: $this->clock->now()->modify('+1 hour'),
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $this->clock->now(),
            tokenHash: $orphanHash,
        ), $orphanHash);

        $this->expectException(AuthenticationException::class);
        $this->manager->authenticate($orphanToken);
    }

    public function testAuthenticateAndLogoutVerifyStoredHashConstantTime(): void
    {
        $now = $this->clock->now();
        $mismatchedSession = new UserSession(
            id: 'sess-tampered',
            userId: 'usr-alice',
            csrfToken: str_repeat('d', 64),
            expiresAt: $now->modify('+1 hour'),
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $now,
            tokenHash: hash('sha256', 'different-token'),
        );

        $repo = new class ($mismatchedSession) implements SessionRepositoryInterface {
            public bool $revokedCalled = false;

            public function __construct(private readonly UserSession $session) {}

            public function findByTokenHash(string $tokenHash): UserSession
            {
                return $this->session;
            }

            public function findById(string $id): UserSession
            {
                return $this->session;
            }

            public function save(UserSession $session, string $tokenHash): void {}

            public function revoke(string $sessionId, DateTimeImmutable $revokedAt): void
            {
                $this->revokedCalled = true;
            }

            public function revokeAllForUser(string $userId, DateTimeImmutable $revokedAt): void {}

            public function touchLastSeen(string $sessionId, DateTimeImmutable $seenAt): void {}

            public function purgeExpired(DateTimeImmutable $now): int
            {
                return 0;
            }
        };

        $manager = new SessionManager($repo, $this->users, $this->clock);

        $manager->logout('candidate-token');
        self::assertFalse($repo->revokedCalled);

        $this->expectException(AuthenticationException::class);
        $manager->authenticate('candidate-token');
    }

    public function testVerifyCsrfUsesConstantTimeComparisonAndRejectsEmptyTokens(): void
    {
        $issued = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple');

        self::assertTrue($this->manager->verifyCsrf($issued->session, $issued->session->csrfToken));
        self::assertFalse($this->manager->verifyCsrf($issued->session, str_repeat('0', 64)));
        self::assertFalse($this->manager->verifyCsrf($issued->session, ''));

        $emptyCsrfSession = new UserSession(
            id: 'sess-empty-csrf',
            userId: 'usr-alice',
            csrfToken: '',
            expiresAt: $this->clock->now()->modify('+1 hour'),
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $this->clock->now(),
        );
        self::assertFalse($this->manager->verifyCsrf($emptyCsrfSession, ''));
        self::assertFalse($this->manager->verifyCsrf($emptyCsrfSession, 'anything'));
    }

    public function testRepositorySaveUpdateRevokeAllAndPurgeExpired(): void
    {
        $now = $this->clock->now();

        $this->users->save(new User(
            id: 'usr-bob',
            username: 'bob',
            email: 'bob@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $this->cachedPasswordHash('bob-secret'),
        ));

        $aliceSession1 = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple', ttlSeconds: 600);
        $aliceSession2 = $this->manager->loginWithPassword('alice', 'correct-horse-battery-staple', ttlSeconds: 3600);
        $bobSession = $this->manager->loginWithPassword('bob', 'bob-secret', ttlSeconds: 3600);

        self::assertNull($this->sessions->findById('missing-session'));
        self::assertNull($this->sessions->findByTokenHash(hash('sha256', 'missing')));

        // Update existing session via save()
        $updatedAlice1 = new UserSession(
            id: $aliceSession1->session->id,
            userId: $aliceSession1->session->userId,
            csrfToken: str_repeat('e', 64),
            expiresAt: $aliceSession1->session->expiresAt,
            revokedAt: null,
            lastSeenAt: $now->modify('+1 minute'),
            createdAt: $aliceSession1->session->createdAt,
        );
        $this->sessions->save($updatedAlice1, hash('sha256', $aliceSession1->plaintextToken));
        $reloaded = $this->sessions->findById($aliceSession1->session->id);
        self::assertNotNull($reloaded);
        self::assertSame(str_repeat('e', 64), $reloaded->csrfToken);

        // revokeAllForUser revokes all of alice's sessions without touching bob's
        $revokeTime = $now->modify('+5 minutes');
        $this->sessions->revokeAllForUser('usr-alice', $revokeTime);

        $alice1After = $this->sessions->findById($aliceSession1->session->id);
        $alice2After = $this->sessions->findById($aliceSession2->session->id);
        $bobAfter = $this->sessions->findById($bobSession->session->id);

        self::assertNotNull($alice1After?->revokedAt);
        self::assertNotNull($alice2After?->revokedAt);
        self::assertSame($revokeTime->getTimestamp(), $alice1After->revokedAt->getTimestamp());
        self::assertSame($revokeTime->getTimestamp(), $alice2After->revokedAt->getTimestamp());
        self::assertNull($bobAfter?->revokedAt);

        // Calling revokeAllForUser again preserves original revokedAt
        $this->sessions->revokeAllForUser('usr-alice', $now->modify('+10 minutes'));
        self::assertSame(
            $revokeTime->getTimestamp(),
            $this->sessions->findById($aliceSession1->session->id)?->revokedAt?->getTimestamp(),
        );

        // purgeExpired deletes sessions with expires_at <= now (exact boundary included)
        $purged = $this->sessions->purgeExpired($now->modify('+600 seconds'));
        self::assertSame(1, $purged);
        self::assertNull($this->sessions->findById($aliceSession1->session->id));
        self::assertNotNull($this->sessions->findById($aliceSession2->session->id));
        self::assertNotNull($this->sessions->findById($bobSession->session->id));

        // Duplicate token_hash throws UserException
        try {
            $this->sessions->save(
                new UserSession(
                    id: 'sess-duplicate-hash',
                    userId: 'usr-bob',
                    csrfToken: str_repeat('1', 64),
                    expiresAt: $now->modify('+1 hour'),
                    revokedAt: null,
                    lastSeenAt: null,
                    createdAt: $now,
                ),
                hash('sha256', $bobSession->plaintextToken),
            );
            self::fail('Expected UserException on duplicate token_hash.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        // Empty tokenHash throws UserException
        $this->expectException(UserException::class);
        $this->sessions->save($bobSession->session, '');
    }

    public function testManagerDefaultsToSystemClock(): void
    {
        $defaultManager = new SessionManager($this->sessions, $this->users);
        $issued = $defaultManager->loginWithPassword('alice', 'correct-horse-battery-staple', ttlSeconds: 600);
        $authenticated = $defaultManager->authenticate($issued->plaintextToken);

        self::assertSame('usr-alice', $authenticated->actor->id());
    }

    private function cachedPasswordHash(string $password): string
    {
        return self::$passwordHashCache[$password] ??= $this->users->hashPassword($password);
    }
}
