<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Integration;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\DbalConnection;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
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
        self::assertSame('tok-sqlite', $actor->id());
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
}
