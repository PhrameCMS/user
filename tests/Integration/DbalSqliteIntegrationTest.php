<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Integration;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\DbalConnection;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Model\AuditQuery;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PHPUnit\Framework\TestCase;

final class DbalSqliteIntegrationTest extends TestCase
{
    private DbalConnection $connection;

    protected function setUp(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('ext-pdo_sqlite is not loaded in this PHP environment.');
        }

        $this->connection = DbalConnection::fromDsn('sqlite::memory:');
        (new UserSchemaInstaller($this->connection))->install();
    }

    public function testEndToEndRepositoriesTokenAuthAndAuditLogOnSqlite(): void
    {
        $users = new DatabaseUserRepository($this->connection);
        $roles = new DatabaseRoleRepository($this->connection);
        $tokens = new DatabaseAgentTokenRepository($this->connection);
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $manager = new AgentTokenManager($tokens, $clock);
        $audit = new DatabaseAuditLogger($this->connection);

        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));
        $now = $clock->now();
        $hash = $users->hashPassword('sqlite-secret-pass');
        $user = new User('usr-1', 'alice', 'alice@example.com', true, ['role-editor'], $now, $now, $hash);
        $users->save($user);

        $loadedUser = $users->findByUsername('alice');
        self::assertNotNull($loadedUser);
        self::assertTrue($users->verifyPassword($loadedUser, 'sqlite-secret-pass'));
        self::assertFalse($users->verifyPassword($loadedUser, 'wrong'));

        $duplicateCaught = false;
        try {
            $users->save(new User('usr-2', 'alice', 'alice2@example.com', true, [], $now, $now));
        } catch (DuplicateUserException) {
            $duplicateCaught = true;
        }
        self::assertTrue($duplicateCaught);

        $issued = $manager->issue('sqlite-bot', ['entity.write'], 'usr-1', $now->modify('+1 hour'), 'tok-sqlite');
        $actor = $manager->authenticate($issued->plaintextToken, 'sess-sqlite');
        self::assertInstanceOf(DisplayableInterface::class, $actor);
        self::assertSame('tok-sqlite', $actor->id());
        self::assertSame('sqlite-bot', $actor->displayName());
        self::assertSame('sqlite-bot', $actor->displayLabel());
        self::assertSame(ActorType::Agent, $actor->type());

        $clock->setNow($now->modify('+1 hour'));
        $expiredCaught = false;
        try {
            $manager->authenticate($issued->plaintextToken);
        } catch (TokenExpiredException) {
            $expiredCaught = true;
        }
        self::assertTrue($expiredCaught);

        $manager->revoke('tok-sqlite');
        $revokedCaught = false;
        try {
            $manager->authenticate($issued->plaintextToken);
        } catch (TokenRevokedException) {
            $revokedCaught = true;
        }
        self::assertTrue($revokedCaught);

        $audit->record(new AuditRecord(
            id: 'aud-sqlite-1',
            occurredAt: $now,
            actorId: 'tok-sqlite',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'sess-sqlite',
            operation: 'entity.write',
            target: 'node-1',
            dryRun: false,
            success: true,
            metadata: ['token' => 'secret-val', 'note' => 'ok'],
        ));

        $recent = $audit->recent(actorId: 'tok-sqlite', operation: 'entity.write');
        self::assertCount(1, $recent);
        self::assertSame('[REDACTED]', $recent[0]->metadata['token']);
        self::assertSame('ok', $recent[0]->metadata['note']);
    }

    public function testEndToEndSessionAuthSchemaAndRoundTripOnSqlite(): void
    {
        // Idempotent second install on SQLite must succeed cleanly
        (new UserSchemaInstaller($this->connection))->install();
        self::assertTrue($this->connection->schema()->hasTable(UserSchemaInstaller::TABLE_SESSIONS));

        $users = new DatabaseUserRepository($this->connection);
        $roles = new DatabaseRoleRepository($this->connection);
        $sessions = new DatabaseSessionRepository($this->connection);
        $clock = new FixedClock(new DateTimeImmutable('2026-11-24T12:00:00+00:00', new DateTimeZone('UTC')));
        $manager = new SessionManager($sessions, $users, $clock);

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $now = $clock->now();
        $users->save(new User(
            id: 'usr-sqlite',
            username: 'sqlite_admin',
            email: 'sqlite_admin@example.com',
            active: true,
            roleIds: ['role-admin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $users->hashPassword('sqlite-session-secret'),
        ));

        $issued = $manager->loginWithPassword('sqlite_admin', 'sqlite-session-secret', ttlSeconds: 1800);
        self::assertSame(hash('sha256', $issued->plaintextToken), $issued->session->tokenHash());

        $clock->setNow($now->modify('+5 minutes'));
        $authenticated = $manager->authenticate($issued->plaintextToken);
        self::assertInstanceOf(DisplayableInterface::class, $authenticated->actor);
        self::assertSame('usr-sqlite', $authenticated->actor->id());
        self::assertSame('sqlite_admin', $authenticated->actor->displayName());
        self::assertSame('sqlite_admin', $authenticated->actor->displayLabel());
        self::assertSame(ActorType::Human, $authenticated->actor->type());
        self::assertSame(['role-admin'], $authenticated->actor->roleIds());
        self::assertSame($issued->session->id, $authenticated->actor->sessionId());
        self::assertTrue($manager->verifyCsrf($authenticated->session, $issued->session->csrfToken));
        self::assertFalse($manager->verifyCsrf($authenticated->session, 'bad-csrf'));

        $reloaded = $sessions->findById($issued->session->id);
        self::assertNotNull($reloaded);
        self::assertNotNull($reloaded->lastSeenAt);
        self::assertSame($now->modify('+5 minutes')->getTimestamp(), $reloaded->lastSeenAt->getTimestamp());

        // Second session for revokeAllForUser + purgeExpired verification
        $second = $manager->loginWithPassword('sqlite_admin', 'sqlite-session-secret', ttlSeconds: 3600);
        $manager->logout($issued->plaintextToken);

        $revokedCaught = false;
        try {
            $manager->authenticate($issued->plaintextToken);
        } catch (TokenRevokedException) {
            $revokedCaught = true;
        }
        self::assertTrue($revokedCaught);

        $sessions->revokeAllForUser('usr-sqlite', $now->modify('+6 minutes'));
        self::assertNotNull($sessions->findById($second->session->id)?->revokedAt);

        $purged = $sessions->purgeExpired($now->modify('+1800 seconds'));
        self::assertSame(1, $purged);
        self::assertNull($sessions->findById($issued->session->id));
        self::assertNotNull($sessions->findById($second->session->id));
    }

    public function testAuditQueryFiltersAndPaginationOnSqlite(): void
    {
        $audit = new DatabaseAuditLogger($this->connection);
        $base = new DateTimeImmutable('2026-12-07T11:00:00+00:00', new DateTimeZone('UTC'));

        $audit->append(new AuditRecord(
            id: 'sql-1',
            occurredAt: $base,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: 'sess-1',
            operation: 'config.get',
            target: null,
            dryRun: false,
            success: true,
            correlationId: 'corr-a',
        ));
        $audit->append(new AuditRecord(
            id: 'sql-2',
            occurredAt: $base->modify('+1 minute'),
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'entity.create',
            target: 'node-1',
            dryRun: false,
            success: true,
            correlationId: 'corr-a',
        ));
        $audit->append(new AuditRecord(
            id: 'sql-3',
            occurredAt: $base->modify('+2 minutes'),
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'role.create',
            target: null,
            dryRun: false,
            success: false,
            correlationId: 'corr-b',
        ));
        $audit->append(new AuditRecord(
            id: 'sql-4',
            occurredAt: $base->modify('+3 minutes'),
            actorId: 'system',
            actorType: ActorType::System,
            onBehalfOf: null,
            sessionId: null,
            operation: 'user.list',
            target: null,
            dryRun: false,
            success: true,
            correlationId: null,
        ));

        $agentOnly = $audit->query(new AuditQuery(actorType: ActorType::Agent));
        self::assertSame(2, $agentOnly->total);
        self::assertSame(['sql-3', 'sql-2'], array_map(static fn(AuditRecord $r): string => $r->id, $agentOnly->records));

        $deniedOnly = $audit->query(new AuditQuery(success: false));
        self::assertSame(1, $deniedOnly->total);
        self::assertSame(['sql-3'], array_map(static fn(AuditRecord $r): string => $r->id, $deniedOnly->records));

        $corrOnly = $audit->query(new AuditQuery(correlationId: 'corr-a'));
        self::assertSame(2, $corrOnly->total);
        self::assertSame(['sql-2', 'sql-1'], array_map(static fn(AuditRecord $r): string => $r->id, $corrOnly->records));

        $denoised = $audit->query(new AuditQuery(
            limit: 1,
            offset: 1,
            excludeOperations: ['config.get', 'user.list'],
        ));
        self::assertSame(2, $denoised->total);
        self::assertSame(1, $denoised->limit);
        self::assertSame(1, $denoised->offset);
        self::assertSame(['sql-2'], array_map(static fn(AuditRecord $r): string => $r->id, $denoised->records));

        $countOnly = $audit->query(new AuditQuery(limit: 0, success: true));
        self::assertSame(3, $countOnly->total);
        self::assertSame([], $countOnly->records);

        // Backward compatibility with recent()
        $recent = $audit->recent(limit: 2, actorId: 'tok-1');
        self::assertSame(['sql-3', 'sql-2'], array_map(static fn(AuditRecord $r): string => $r->id, $recent));
    }

    public function testCaseInsensitiveEmailUniquenessAndSchemaConstraintOnSqlite(): void
    {
        $users = new DatabaseUserRepository($this->connection);
        $now = new DateTimeImmutable('2026-12-08T12:00:00+00:00', new DateTimeZone('UTC'));

        $users->save(new User('usr-admin', 'admin', '  Admin@Example.COM  ', true, [], $now, $now));
        $users->save(new User('usr-bob', 'bob', 'bob@example.com', true, [], $now, $now));

        $reloaded = $users->findById('usr-admin');
        self::assertNotNull($reloaded);
        self::assertSame('admin@example.com', $reloaded->email);

        self::assertSame('usr-admin', $users->findByEmail('Admin@example.com')?->id);
        self::assertSame('usr-admin', $users->findByEmail('ADMIN@EXAMPLE.COM')?->id);

        // Insert collision (Admin@example.com vs admin@example.com)
        $insertCollided = false;
        try {
            $users->save(new User('usr-dup', 'dup', 'Admin@example.com', true, [], $now, $now));
        } catch (DuplicateUserException $e) {
            $insertCollided = str_contains($e->getMessage(), 'admin@example.com');
        }
        self::assertTrue($insertCollided);

        // Update collision (bob -> Admin@example.com)
        $updateCollided = false;
        try {
            $users->save(new User('usr-bob', 'bob', 'Admin@example.com', true, [], $now, $now));
        } catch (DuplicateUserException $e) {
            $updateCollided = str_contains($e->getMessage(), 'admin@example.com');
        }
        self::assertTrue($updateCollided);

        // Database-level unique index enforces uniqueness even on direct SQLite inserts.
        $dbUniqueViolated = false;
        try {
            $this->connection->query()->table(UserSchemaInstaller::TABLE_USERS)->insert([
                'id' => 'usr-raw-dup',
                'username' => 'raw_dup',
                'email' => 'admin@example.com',
                'password_hash' => null,
                'active' => true,
                'created_at' => '2026-12-08 12:00:00',
                'updated_at' => '2026-12-08 12:00:00',
            ]);
        } catch (UniqueConstraintViolationException) {
            $dbUniqueViolated = true;
        }
        self::assertTrue($dbUniqueViolated, 'Expected SQLite unique index uniq_phrame_users_email to reject duplicate email.');
    }

    public function testEndToEndOneTimeLoginRoundTripOnSqlite(): void
    {
        self::assertTrue($this->connection->schema()->hasTable(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS));

        $users = new DatabaseUserRepository($this->connection);
        $sessions = new DatabaseSessionRepository($this->connection);
        $tokens = new DatabaseOneTimeLoginTokenRepository($this->connection);
        $audit = new DatabaseAuditLogger($this->connection);
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC')));
        $sessionManager = new SessionManager($sessions, $users, $clock);
        $otlManager = new OneTimeLoginManager($tokens, $sessions, $users, $clock, $audit);

        $now = $clock->now();
        $users->save(new User('usr-otl-1', 'otl_alice', 'otl_alice@example.com', true, [], $now, $now));
        $users->save(new User('usr-otl-2', 'otl_bob', 'otl_bob@example.com', true, [], $now, $now));

        $issued = $otlManager->issue(
            userId: 'usr-otl-1',
            purpose: OneTimeLoginPurpose::Login,
            ttlSeconds: 600,
            redirectPath: '/admin/settings',
        );
        $expectedHash = hash('sha256', $issued->plaintextToken);

        $rawRow = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('id', '=', $issued->token->id)
            ->first();
        self::assertNotNull($rawRow);
        self::assertSame($expectedHash, $rawRow['token_hash']);
        self::assertSame('/admin/settings', $rawRow['redirect_path']);

        // Peek does not consume
        $peeked = $otlManager->peek($issued->plaintextToken);
        self::assertSame($issued->token->id, $peeked->id);
        self::assertNull($peeked->consumedAt);

        // Redeem consumes atomically and mints a working SQLite session
        $clock->setNow($now->modify('+2 minutes'));
        $redeemed = $otlManager->redeem($issued->plaintextToken, sessionTtlSeconds: 1800);
        self::assertSame('usr-otl-1', $redeemed->user->id);
        self::assertNotNull($redeemed->token->consumedAt);
        self::assertSame($clock->now()->getTimestamp(), $redeemed->token->consumedAt->getTimestamp());

        $authenticated = $sessionManager->authenticate($redeemed->session->plaintextToken);
        self::assertSame('usr-otl-1', $authenticated->actor->id());
        self::assertSame($redeemed->session->session->id, $authenticated->session->id);

        // Replay is rejected
        $replayRejected = false;
        try {
            $otlManager->redeem($issued->plaintextToken);
        } catch (TokenRevokedException) {
            $replayRejected = true;
        }
        self::assertTrue($replayRejected);

        // revokeAllForUser filters by purpose and purgeExpired deletes expired rows
        $clock->setNow($now);
        $resetToken = $otlManager->issue('usr-otl-1', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 600);
        $loginToken = $otlManager->issue('usr-otl-1', OneTimeLoginPurpose::Login, ttlSeconds: 600);
        $bobShortToken = $otlManager->issue('usr-otl-2', OneTimeLoginPurpose::Login, ttlSeconds: 120);

        $otlManager->revokeAllForUser('usr-otl-1', OneTimeLoginPurpose::PasswordReset);
        self::assertSame($loginToken->token->id, $otlManager->peek($loginToken->plaintextToken)->id);
        $resetRevoked = false;
        try {
            $otlManager->peek($resetToken->plaintextToken);
        } catch (TokenRevokedException) {
            $resetRevoked = true;
        }
        self::assertTrue($resetRevoked);

        $clock->setNow($now->modify('+120 seconds'));
        self::assertSame(1, $otlManager->purgeExpired());
        self::assertNull($tokens->findByTokenHash(hash('sha256', $bobShortToken->plaintextToken)));
        self::assertNotNull($tokens->findByTokenHash(hash('sha256', $loginToken->plaintextToken)));

        // Audit logs contain zero secrets
        $records = $audit->recent(limit: 10);
        self::assertGreaterThanOrEqual(2, count($records));
        $auditDump = json_encode(
            array_map(static fn(AuditRecord $r): array => $r->metadata, $records),
            JSON_THROW_ON_ERROR,
        );
        self::assertStringNotContainsString($issued->plaintextToken, $auditDump);
        self::assertStringNotContainsString($expectedHash, $auditDump);
        self::assertStringNotContainsString($redeemed->session->plaintextToken, $auditDump);
    }
}
