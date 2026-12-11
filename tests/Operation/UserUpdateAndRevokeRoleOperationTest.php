<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Database\Driver\DbalConnection;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Contract\OneTimeLoginManagerInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\UserRevokeRoleOperation;
use PhrameCms\User\Operation\UserUpdateOperation;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Container\ContainerInterface;
use Throwable;

final class UserUpdateAndRevokeRoleOperationTest extends TestCase
{
    /** @var array<string, string> */
    private static array $passwordHashCache = [];

    public function testUserUpdateEmailDeactivateSessionRevocationDryRunAndAudit(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $sessions = $this->getService($container, SessionRepositoryInterface::class);
        $sessionAuth = $this->getService($container, SessionAuthenticatorInterface::class);
        $otlManager = $this->getService($container, OneTimeLoginManagerInterface::class);
        $audits = $this->getService($container, AuditRepositoryInterface::class);
        self::assertInstanceOf(DatabaseUserRepository::class, $users);

        $validator = new JsonSchemaValidator();
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));

        $users->save(new User(
            id: 'usr-admin',
            username: 'admin',
            email: 'admin@example.com',
            active: true,
            roleIds: ['role-admin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: self::cachedPasswordHash($users, 'admin-secret-123'),
        ));
        $users->save(new User(
            id: 'usr-bob',
            username: 'bob',
            email: 'bob@example.com',
            active: true,
            roleIds: ['role-editor'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: self::cachedPasswordHash($users, 'bob-secret-123'),
        ));

        $bobSession = $sessionAuth->loginWithPassword('bob', 'bob-secret-123', ttlSeconds: 3600);
        self::assertSame('usr-bob', $sessionAuth->authenticate($bobSession->plaintextToken)->actor->id());

        $bobLoginOtl = $otlManager->issue('usr-bob', OneTimeLoginPurpose::Login, ttlSeconds: 3600);
        $bobResetOtl = $otlManager->issue('usr-bob', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 3600);
        $adminLoginOtl = $otlManager->issue('usr-admin', OneTimeLoginPurpose::Login, ttlSeconds: 3600);

        $adminActor = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        // 1. Dry-run preview for email change + deactivation does NOT mutate user or revoke sessions
        $clock->setNow($now->modify('+5 minutes'));
        $dryRun = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'email' => '  bob.new@example.com  ',
                'active' => false,
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-dry', dryRun: true),
        ));

        self::assertTrue($dryRun->dryRun);
        self::assertTrue($validator->validate($dryRun->data, $registry->get('user.update')->metadata()->outputSchema)->isValid());
        self::assertFalse($dryRun->data['updated']);
        self::assertFalse($dryRun->data['sessions_revoked']);
        self::assertTrue($dryRun->data['would_revoke_sessions']);
        self::assertSame(['email' => 'bob@example.com', 'active' => true], $dryRun->diff['before'] ?? null);
        self::assertSame([
            'email' => 'bob.new@example.com',
            'active' => false,
            'revoke_sessions' => true,
        ], $dryRun->diff['after'] ?? null);
        self::assertSame('user:usr-bob', $dryRun->target);
        self::assertNotNull($dryRun->beforeHash);
        self::assertNotNull($dryRun->afterHash);
        self::assertNotSame($dryRun->beforeHash, $dryRun->afterHash);

        // User, session, and pending OTL tokens are still untouched after dry-run
        $bobAfterDry = $users->findById('usr-bob');
        self::assertNotNull($bobAfterDry);
        self::assertSame('bob@example.com', $bobAfterDry->email);
        self::assertTrue($bobAfterDry->active);
        self::assertSame('usr-bob', $sessionAuth->authenticate($bobSession->plaintextToken)->actor->id());
        self::assertSame($bobLoginOtl->token->id, $otlManager->peek($bobLoginOtl->plaintextToken)->id);
        self::assertSame($bobResetOtl->token->id, $otlManager->peek($bobResetOtl->plaintextToken)->id);

        // 2. Live update: email trimmed + deactivated -> active sessions immediately revoked
        $live = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'email' => '  bob.new@example.com  ',
                'active' => false,
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-live'),
        ));

        self::assertFalse($live->dryRun);
        self::assertTrue($validator->validate($live->data, $registry->get('user.update')->metadata()->outputSchema)->isValid());
        self::assertTrue($live->data['updated']);
        self::assertTrue($live->data['sessions_revoked']);
        self::assertArrayNotHasKey('would_revoke_sessions', $live->data);

        $bobAfterLive = $users->findById('usr-bob');
        self::assertNotNull($bobAfterLive);
        self::assertSame('bob.new@example.com', $bobAfterLive->email);
        self::assertFalse($bobAfterLive->active);
        self::assertSame($clock->now()->getTimestamp(), $bobAfterLive->updatedAt->getTimestamp());
        // Password hash and roles must be preserved
        self::assertTrue($users->verifyPassword($bobAfterLive, 'bob-secret-123'));
        self::assertSame(['role-editor'], $bobAfterLive->roleIds);

        // Active session and pending OTL tokens must be revoked immediately (admin's token untouched)
        self::assertNotNull($sessions->findById($bobSession->session->id)?->revokedAt);
        $this->assertThrows(TokenRevokedException::class, static function () use ($sessionAuth, $bobSession): void {
            $sessionAuth->authenticate($bobSession->plaintextToken);
        });
        foreach ([$bobLoginOtl, $bobResetOtl] as $revokedOtl) {
            $this->assertThrows(TokenRevokedException::class, static function () use ($otlManager, $revokedOtl): void {
                $otlManager->peek($revokedOtl->plaintextToken);
            });
        }
        self::assertSame($adminLoginOtl->token->id, $otlManager->peek($adminLoginOtl->plaintextToken)->id);

        // 3. No-op update does not report updated=true or sessions_revoked=true
        $noop = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'email' => 'bob.new@example.com',
                'active' => false,
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-noop'),
        ));
        self::assertFalse($noop->data['updated']);
        self::assertFalse($noop->data['sessions_revoked']);
        self::assertSame($noop->beforeHash, $noop->afterHash);

        // 4. Reactivating a user sets updated=true and sessions_revoked=false
        $reactivated = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'active' => true,
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-reactivate'),
        ));
        self::assertTrue($reactivated->data['updated']);
        self::assertFalse($reactivated->data['sessions_revoked']);
        self::assertTrue($users->findById('usr-bob')?->active);

        // OTL tokens revoked during deactivation must NOT revive after reactivation
        foreach ([$bobLoginOtl, $bobResetOtl] as $revokedOtl) {
            $this->assertThrows(TokenRevokedException::class, static function () use ($otlManager, $revokedOtl): void {
                $otlManager->redeem($revokedOtl->plaintextToken);
            });
        }

        // 5. Updating only email normalizes mixed-case email, keeps active status, and does not revoke sessions or OTL tokens
        $bobSession2 = $sessionAuth->loginWithPassword('bob', 'bob-secret-123', ttlSeconds: 3600);
        $bobFreshOtl = $otlManager->issue('usr-bob', OneTimeLoginPurpose::Login, ttlSeconds: 3600);
        $emailOnly = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'email' => '  Bob.Final@Example.COM  ',
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-email-only'),
        ));
        self::assertTrue($emailOnly->data['updated']);
        self::assertFalse($emailOnly->data['sessions_revoked']);
        self::assertSame('bob.final@example.com', $users->findById('usr-bob')->email);
        self::assertSame('usr-bob', $sessionAuth->authenticate($bobSession2->plaintextToken)->actor->id());
        self::assertSame($bobFreshOtl->token->id, $otlManager->peek($bobFreshOtl->plaintextToken)->id);

        // 5b. Updating same user's email with only case differences is a clean no-op
        $caseOnlyNoop = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: [
                'user_id' => 'usr-bob',
                'email' => 'BOB.FINAL@EXAMPLE.COM',
            ],
            context: new ExecutionContext($adminActor, 'corr-upd-email-case-noop'),
        ));
        self::assertFalse($caseOnlyNoop->data['updated']);
        self::assertSame($caseOnlyNoop->beforeHash, $caseOnlyNoop->afterHash);

        // 6. Duplicate email (exact and case-variant) rejected with DuplicateUserException on dry-run and live
        foreach ([['admin@example.com', false], ['Admin@example.com', true], ['Admin@example.com', false]] as [$candidateEmail, $dryRun]) {
            $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $adminActor, $candidateEmail, $dryRun): void {
                $bus->execute(new OperationRequest(
                    operation: 'user.update',
                    input: [
                        'user_id' => 'usr-bob',
                        'email' => $candidateEmail,
                    ],
                    context: new ExecutionContext($adminActor, 'corr-upd-dup-email-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });
        }

        // Audit records captured both dry-run and live executions
        $records = $audits->recent(limit: 20, operation: 'user.update');
        self::assertGreaterThanOrEqual(5, count($records));
    }

    public function testUserUpdateSelfLockoutAndLastAdminGuardrails(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.admin', 'user.write']));

        $users->save(new User('usr-admin-1', 'admin1', 'admin1@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-inactive-admin', 'inactive_admin', 'inactive@example.com', false, ['role-super'], $now, $now));

        $admin1 = new AuthenticatedActor('usr-admin-1', ActorType::Human, roleIds: ['role-super']);
        $agentWriter = new AuthenticatedActor('tok-writer', ActorType::Agent, scopes: ['user.write']);
        $superAgent = new AuthenticatedActor('tok-super', ActorType::Agent, scopes: ['*']);

        // 1. Actor cannot deactivate themselves (even on dry_run)
        $this->assertThrows(UserException::class, static function () use ($bus, $admin1): void {
            $bus->execute(new OperationRequest(
                operation: 'user.update',
                input: ['user_id' => 'usr-admin-1', 'active' => false],
                context: new ExecutionContext($admin1, 'corr-self-lockout', dryRun: true),
            ));
        });

        // Actor CAN still update their own email
        $selfEmail = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-admin-1', 'email' => 'admin1.updated@example.com'],
            context: new ExecutionContext($admin1, 'corr-self-email'),
        ));
        self::assertTrue($selfEmail->data['updated']);

        // 2a. Agent with user.write-only is denied by privilege dominance when targeting super-admin
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $agentWriter): void {
            $bus->execute(new OperationRequest(
                operation: 'user.update',
                input: ['user_id' => 'usr-admin-1', 'active' => false],
                context: new ExecutionContext($agentWriter, 'corr-writer-dominance-block'),
            ));
        });

        // 2b. Super-admin agent CANNOT deactivate the last active admin (inactive admin does not count!)
        $this->assertThrows(UserException::class, static function () use ($bus, $superAgent): void {
            $bus->execute(new OperationRequest(
                operation: 'user.update',
                input: ['user_id' => 'usr-admin-1', 'active' => false],
                context: new ExecutionContext($superAgent, 'corr-last-admin-block'),
            ));
        });

        // 3. Adding a second active user with user.admin permission allows deactivating the other admin
        $users->save(new User('usr-admin-2', 'admin2', 'admin2@example.com', true, ['role-uadmin'], $now, $now));

        // Self-deactivation is STILL forbidden even when a second active admin exists
        $this->assertThrows(UserException::class, static function () use ($bus, $admin1): void {
            $bus->execute(new OperationRequest(
                operation: 'user.update',
                input: ['user_id' => 'usr-admin-1', 'active' => false],
                context: new ExecutionContext($admin1, 'corr-self-still-blocked'),
            ));
        });

        // Admin1 CAN deactivate Admin2 because Admin1 remains an active admin
        $deactivatedAdmin2 = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-admin-2', 'active' => false],
            context: new ExecutionContext($admin1, 'corr-deactivate-second-admin'),
        ));
        self::assertTrue($deactivatedAdmin2->data['updated']);
        self::assertFalse($users->findById('usr-admin-2')?->active);
    }

    public function testUserUpdatePrivilegeDominanceEnforcedForEmailAndActive(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $sessions = $this->getService($container, SessionRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.write', 'user.admin']));
        $roles->save(new Role('role-writer', 'writer', 'User Writer', ['user.write']));

        $users->save(new User('usr-super-1', 'super1', 'super1@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-super-2', 'super2', 'super2@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-super-off', 'super_off', 'super_off@example.com', false, ['role-super'], $now, $now));
        $users->save(new User('usr-uadmin', 'uadmin', 'uadmin@example.com', true, ['role-uadmin'], $now, $now));
        $users->save(new User('usr-writer', 'writer', 'writer@example.com', true, ['role-writer'], $now, $now));
        $users->save(new User('usr-plain', 'plain', 'plain@example.com', true, [], $now, $now));

        $humanWriter = new AuthenticatedActor('usr-writer', ActorType::Human, roleIds: ['role-writer']);
        $agentWriter = new AuthenticatedActor('tok-writer', ActorType::Agent, scopes: ['user.write'], onBehalfOf: 'usr-super-1');
        $humanUadmin = new AuthenticatedActor('usr-uadmin', ActorType::Human, roleIds: ['role-uadmin']);
        $super1 = new AuthenticatedActor('usr-super-1', ActorType::Human, roleIds: ['role-super']);

        // 1. user.write-only actors (human & agent) cannot change email, deactivate non-last admin, or reactivate inactive super-admin
        $blockedPayloads = [
            ['user_id' => 'usr-super-2', 'email' => 'hijack@example.com'],
            ['user_id' => 'usr-super-2', 'active' => false],
            ['user_id' => 'usr-super-off', 'active' => true],
            ['user_id' => 'usr-uadmin', 'email' => 'hijack-ua@example.com'],
        ];

        foreach ([$humanWriter, $agentWriter] as $writer) {
            foreach ($blockedPayloads as $payload) {
                foreach ([false, true] as $dryRun) {
                    $this->assertThrows(AuthorizationException::class, static function () use ($bus, $writer, $payload, $dryRun): void {
                        $bus->execute(new OperationRequest(
                            operation: 'user.update',
                            input: $payload,
                            context: new ExecutionContext($writer, 'corr-upd-dom-deny', dryRun: $dryRun),
                        ));
                    });
                }
            }
        }

        // Verify untouched state
        self::assertSame('super2@example.com', $users->findById('usr-super-2')?->email);
        self::assertTrue($users->findById('usr-super-2')?->active);
        self::assertFalse($users->findById('usr-super-off')?->active);

        // 2. user.write-only actor CAN update a role-less user (and their own email)
        $plainUpdated = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-plain', 'email' => 'plain.new@example.com', 'active' => false],
            context: new ExecutionContext($agentWriter, 'corr-upd-plain-ok'),
        ));
        self::assertTrue($plainUpdated->data['updated']);

        $selfEmail = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-writer', 'email' => 'writer.new@example.com'],
            context: new ExecutionContext($humanWriter, 'corr-upd-writer-self'),
        ));
        self::assertTrue($selfEmail->data['updated']);

        // 3. user.admin (without '*') cannot update super-admin, but CAN update writer (dryRun & live)
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanUadmin): void {
            $bus->execute(new OperationRequest(
                operation: 'user.update',
                input: ['user_id' => 'usr-super-2', 'email' => 'uadmin-takeover@example.com'],
                context: new ExecutionContext($humanUadmin, 'corr-uadmin-super-deny'),
            ));
        });

        $uadminDry = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-writer', 'email' => 'writer.by.uadmin@example.com'],
            context: new ExecutionContext($humanUadmin, 'corr-uadmin-writer-dry', dryRun: true),
        ));
        self::assertTrue($uadminDry->dryRun);

        $uadminLive = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-writer', 'email' => 'writer.by.uadmin@example.com'],
            context: new ExecutionContext($humanUadmin, 'corr-uadmin-writer-live'),
        ));
        self::assertTrue($uadminLive->data['updated']);

        // 4. Super-admin (*) succeeds updating another super-admin (dryRun & live)
        $superDry = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-super-2', 'email' => 'super2.new@example.com', 'active' => false],
            context: new ExecutionContext($super1, 'corr-super-upd-dry', dryRun: true),
        ));
        self::assertTrue($superDry->dryRun);

        $superLive = $bus->execute(new OperationRequest(
            operation: 'user.update',
            input: ['user_id' => 'usr-super-2', 'email' => 'super2.new@example.com', 'active' => false],
            context: new ExecutionContext($super1, 'corr-super-upd-live'),
        ));
        self::assertTrue($superLive->data['updated']);
        self::assertFalse($users->findById('usr-super-2')?->active);

        // 5. Trusted System actor succeeds on direct execution
        $directUpdate = new UserUpdateOperation($users, $roles, $sessions, $clock);
        $sysRes = $directUpdate->execute(
            ['user_id' => 'usr-super-1', 'email' => 'super1.sys@example.com'],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'corr-sys-upd'),
        );
        self::assertTrue($sysRes->data['updated']);
    }

    public function testUserRevokeRoleHappyPathIdempotencyDryRunAndLastAdminGuardrails(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $validator = new JsonSchemaValidator();
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super', ['*']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.admin']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));
        $roles->save(new Role('role-viewer', 'viewer', 'Viewer', ['entity.read']));

        $users->save(new User('usr-admin-1', 'admin1', 'admin1@example.com', true, ['role-editor', 'role-super'], $now, $now));
        $users->save(new User('usr-inactive-admin', 'inactive', 'inactive@example.com', false, ['role-super'], $now, $now));
        $users->save(new User('usr-editor', 'editor', 'editor@example.com', true, ['role-editor', 'role-viewer'], $now, $now));

        $admin1 = new AuthenticatedActor('usr-admin-1', ActorType::Human, roleIds: ['role-super']);
        $agentAdmin = new AuthenticatedActor('tok-uadmin', ActorType::Agent, scopes: ['user.admin']);

        // 1. Dry-run revoke on regular user does NOT mutate roles
        $dryRevoke = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-editor', 'role_id' => 'role-viewer'],
            context: new ExecutionContext($admin1, 'corr-rev-dry', dryRun: true),
        ));
        self::assertTrue($dryRevoke->dryRun);
        self::assertTrue($validator->validate($dryRevoke->data, $registry->get('user.revoke_role')->metadata()->outputSchema)->isValid());
        self::assertFalse($dryRevoke->data['revoked']);
        self::assertSame(['role-editor'], $dryRevoke->data['role_ids']);
        self::assertSame(['role_ids' => ['role-editor', 'role-viewer']], $dryRevoke->diff['before'] ?? null);
        self::assertSame(['role_ids' => ['role-editor']], $dryRevoke->diff['after'] ?? null);
        self::assertSame(['role-editor', 'role-viewer'], $users->findById('usr-editor')?->roleIds);

        // 2. Live revoke removes role and returns sorted remaining roles
        $liveRevoke = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-editor', 'role_id' => 'role-viewer'],
            context: new ExecutionContext($admin1, 'corr-rev-live'),
        ));
        self::assertTrue($liveRevoke->data['revoked']);
        self::assertSame(['role-editor'], $liveRevoke->data['role_ids']);
        self::assertSame(['role-editor'], $users->findById('usr-editor')?->roleIds);

        // 3. Idempotent revoke of an unassigned role returns revoked: false
        $idempotentRevoke = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-editor', 'role_id' => 'role-viewer'],
            context: new ExecutionContext($admin1, 'corr-rev-idempotent'),
        ));
        self::assertFalse($idempotentRevoke->data['revoked']);
        self::assertSame(['role-editor'], $idempotentRevoke->data['role_ids']);
        self::assertSame($idempotentRevoke->beforeHash, $idempotentRevoke->afterHash);

        // 4. Last active admin CANNOT have their last admin role revoked (by self or by agent, live or dry_run)
        $this->assertThrows(UserException::class, static function () use ($bus, $admin1): void {
            $bus->execute(new OperationRequest(
                operation: 'user.revoke_role',
                input: ['user_id' => 'usr-admin-1', 'role_id' => 'role-super'],
                context: new ExecutionContext($admin1, 'corr-rev-last-admin-self'),
            ));
        });

        $this->assertThrows(UserException::class, static function () use ($bus, $agentAdmin): void {
            $bus->execute(new OperationRequest(
                operation: 'user.revoke_role',
                input: ['user_id' => 'usr-admin-1', 'role_id' => 'role-super'],
                context: new ExecutionContext($agentAdmin, 'corr-rev-last-admin-agent', dryRun: true),
            ));
        });

        // 5. Revoking a NON-admin role from the last active admin IS allowed
        $nonAdminRevoke = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-admin-1', 'role_id' => 'role-editor'],
            context: new ExecutionContext($admin1, 'corr-rev-non-admin-role'),
        ));
        self::assertTrue($nonAdminRevoke->data['revoked']);
        self::assertSame(['role-super'], $users->findById('usr-admin-1')?->roleIds);

        // 6. Revoking one of TWO admin roles from the last active admin IS allowed (they retain the other admin role)
        $users->assignRole('usr-admin-1', 'role-uadmin');
        $oneOfTwo = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-admin-1', 'role_id' => 'role-uadmin'],
            context: new ExecutionContext($admin1, 'corr-rev-one-of-two'),
        ));
        self::assertTrue($oneOfTwo->data['revoked']);
        self::assertSame(['role-super'], $users->findById('usr-admin-1')?->roleIds);

        // 7. Revoking an admin role from an INACTIVE user IS allowed
        $inactiveRevoke = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-inactive-admin', 'role_id' => 'role-super'],
            context: new ExecutionContext($admin1, 'corr-rev-inactive'),
        ));
        self::assertTrue($inactiveRevoke->data['revoked']);
        self::assertSame([], $users->findById('usr-inactive-admin')?->roleIds);

        // 8. When a second active admin exists, revoking admin role from one of them IS allowed
        $users->save(new User('usr-admin-2', 'admin2', 'admin2@example.com', true, ['role-uadmin'], $now, $now));
        $revokeSecond = $bus->execute(new OperationRequest(
            operation: 'user.revoke_role',
            input: ['user_id' => 'usr-admin-2', 'role_id' => 'role-uadmin'],
            context: new ExecutionContext($admin1, 'corr-rev-second-admin'),
        ));
        self::assertTrue($revokeSecond->data['revoked']);
        self::assertSame([], $users->findById('usr-admin-2')?->roleIds);
    }

    public function testRbacValidationAndMissingEntityErrors(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $sessions = $this->getService($container, SessionRepositoryInterface::class);
        $validator = new JsonSchemaValidator();
        $now = $clock->now();

        $roles->save(new Role('role-r', 'r', 'R', ['user.read']));
        $users->save(new User('usr-1', 'u1', 'u1@example.com', true, ['role-r'], $now, $now));

        $reader = new AuthenticatedActor('tok-read', ActorType::Agent, scopes: ['user.read']);
        $writer = new AuthenticatedActor('tok-write', ActorType::Agent, scopes: ['user.write']);
        $admin = new AuthenticatedActor('tok-admin', ActorType::Agent, scopes: ['*']);

        // RBAC denials
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $reader): void {
            $bus->execute(new OperationRequest(
                'user.update',
                ['user_id' => 'usr-1', 'email' => 'x@example.com'],
                new ExecutionContext($reader, 'c-deny-upd'),
            ));
        });

        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $writer): void {
            $bus->execute(new OperationRequest(
                'user.revoke_role',
                ['user_id' => 'usr-1', 'role_id' => 'role-r'],
                new ExecutionContext($writer, 'c-deny-rev'),
            ));
        });

        // Missing user / missing role errors
        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.update',
                ['user_id' => 'usr-missing', 'email' => 'x@example.com'],
                new ExecutionContext($admin, 'c-miss-u1'),
            ));
        });

        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.revoke_role',
                ['user_id' => 'usr-missing', 'role_id' => 'role-r'],
                new ExecutionContext($admin, 'c-miss-u2'),
            ));
        });

        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.revoke_role',
                ['user_id' => 'usr-1', 'role_id' => 'role-missing'],
                new ExecutionContext($admin, 'c-miss-r'),
            ));
        });

        // Schema validation checks
        $updSchema = $registry->get('user.update')->metadata()->inputSchema;
        self::assertFalse($validator->validate(['email' => 'a@b.com'], $updSchema)->isValid());
        self::assertFalse($validator->validate(['user_id' => 'u', 'extra' => 1], $updSchema)->isValid());
        self::assertFalse($validator->validate(['user_id' => 'u', 'active' => 'no'], $updSchema)->isValid());

        $revSchema = $registry->get('user.revoke_role')->metadata()->inputSchema;
        self::assertFalse($validator->validate(['user_id' => 'u'], $revSchema)->isValid());
        self::assertFalse($validator->validate(['user_id' => 'u', 'role_id' => 'r', 'extra' => 1], $revSchema)->isValid());

        // Direct execute() validation errors + default SystemClock fallback
        $directUpdate = new UserUpdateOperation($users, $roles, $sessions);
        $directRevoke = new UserRevokeRoleOperation($users, $roles);
        $ctx = new ExecutionContext($admin, 'c-direct');

        $invalidCases = [
            ['/', static fn(): mixed => $directUpdate->execute(['user_id' => 'usr-1'], $ctx)],
            ['/email', static fn(): mixed => $directUpdate->execute(['user_id' => 'usr-1', 'email' => 'not-an-email'], $ctx)],
            ['/active', static fn(): mixed => $directUpdate->execute(['user_id' => 'usr-1', 'active' => 'yes'], $ctx)],
            ['/user_id', static fn(): mixed => $directUpdate->execute(['user_id' => '', 'active' => false], $ctx)],
            ['/user_id', static fn(): mixed => $directRevoke->execute(['user_id' => '', 'role_id' => 'role-r'], $ctx)],
            ['/role_id', static fn(): mixed => $directRevoke->execute(['user_id' => 'usr-1', 'role_id' => ''], $ctx)],
        ];

        foreach ($invalidCases as [$expectedPath, $call]) {
            try {
                $call();
                self::fail(sprintf('Expected ValidationException at "%s".', $expectedPath));
            } catch (ValidationException $e) {
                self::assertArrayHasKey($expectedPath, $e->validationResult()->errorsByPath());
            }
        }

        // Exercise default SystemClock on UserUpdateOperation
        $sysClockRes = $directUpdate->execute(['user_id' => 'usr-1', 'email' => 'sysclock@example.com'], $ctx);
        self::assertTrue($sysClockRes->data['updated']);
    }

    public function testSqliteIntegrationForUserUpdateAndRevokeRole(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('ext-pdo_sqlite is not loaded in this PHP environment.');
        }

        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(DbalConnection::fromDsn('sqlite::memory:'), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $sessionAuth = $this->getService($container, SessionAuthenticatorInterface::class);
        $otlManager = $this->getService($container, OneTimeLoginManagerInterface::class);
        self::assertInstanceOf(DatabaseUserRepository::class, $users);
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $users->save(new User(
            'usr-alice',
            'alice',
            'alice@example.com',
            true,
            ['role-editor'],
            $now,
            $now,
            self::cachedPasswordHash($users, 'sqlite-alice-pw'),
        ));

        $preResetSession = $sessionAuth->loginWithPassword('alice', 'sqlite-alice-pw', ttlSeconds: 3600);
        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        // Password reset revokes existing sessions and pending OTL tokens on SQLite
        $preResetOtl = $otlManager->issue('usr-alice', OneTimeLoginPurpose::Login, ttlSeconds: 3600);
        $bus->execute(new OperationRequest(
            'user.set_password',
            ['user_id' => 'usr-alice', 'password' => 'sqlite-alice-pw-2'],
            new ExecutionContext($admin, 'corr-sql-set-pw'),
        ));
        $this->assertThrows(TokenRevokedException::class, static function () use ($sessionAuth, $preResetSession): void {
            $sessionAuth->authenticate($preResetSession->plaintextToken);
        });
        $this->assertThrows(TokenRevokedException::class, static function () use ($otlManager, $preResetOtl): void {
            $otlManager->redeem($preResetOtl->plaintextToken);
        });

        // Mint a fresh session and OTL token before deactivation so user.update revokes both on SQLite
        $session = $sessionAuth->loginWithPassword('alice', 'sqlite-alice-pw-2', ttlSeconds: 3600);
        $preDeactivateOtl = $otlManager->issue('usr-alice', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 3600);

        $bus->execute(new OperationRequest(
            'user.update',
            ['user_id' => 'usr-alice', 'email' => '  Alice.New@Example.COM  ', 'active' => false],
            new ExecutionContext($admin, 'corr-sql-upd'),
        ));

        $reloaded = $users->findByEmail('ALICE.NEW@example.com');
        self::assertNotNull($reloaded);
        self::assertSame('usr-alice', $reloaded->id);
        self::assertSame('alice.new@example.com', $reloaded->email);
        self::assertFalse($reloaded->active);

        // Case-insensitive email collision on SQLite for both user.create and user.update
        $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.create',
                ['username' => 'admin_clone', 'email' => 'Admin@example.com'],
                new ExecutionContext($admin, 'corr-sql-create-dup-email'),
            ));
        });

        $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.update',
                ['user_id' => 'usr-alice', 'email' => 'Admin@example.com'],
                new ExecutionContext($admin, 'corr-sql-update-dup-email'),
            ));
        });

        $this->assertThrows(TokenRevokedException::class, static function () use ($sessionAuth, $session): void {
            $sessionAuth->authenticate($session->plaintextToken);
        });

        // Reactivating usr-alice does NOT revive the OTL token revoked during deactivation
        $bus->execute(new OperationRequest(
            'user.update',
            ['user_id' => 'usr-alice', 'active' => true],
            new ExecutionContext($admin, 'corr-sql-reactivate'),
        ));
        $this->assertThrows(TokenRevokedException::class, static function () use ($otlManager, $preDeactivateOtl): void {
            $otlManager->redeem($preDeactivateOtl->plaintextToken);
        });

        $bus->execute(new OperationRequest(
            'user.revoke_role',
            ['user_id' => 'usr-alice', 'role_id' => 'role-editor'],
            new ExecutionContext($admin, 'corr-sql-rev'),
        ));
        self::assertSame([], $users->findById('usr-alice')?->roleIds);
    }

    private function bootKernelWithClock(ConnectionInterface $connection, FixedClock $clock): Kernel
    {
        $clockModule = new class ($clock) implements ModuleInterface {
            public function __construct(private readonly FixedClock $clock) {}

            public function name(): string
            {
                return 'test.clock';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(ClockInterface::class, fn(): ClockInterface => $this->clock);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            $clockModule,
            new DatabaseModule($connection),
            new UserModule(),
        ]);
        $kernel->boot();

        return $kernel;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T
     */
    private function getService(ContainerInterface $container, string $type): object
    {
        $service = $container->get($type);
        self::assertInstanceOf($type, $service);

        return $service;
    }

    /**
     * @param class-string<Throwable> $exceptionClass
     * @param callable(): void $callback
     */
    private function assertThrows(string $exceptionClass, callable $callback): void
    {
        try {
            $callback();
            self::fail(sprintf('Expected %s to be thrown.', $exceptionClass));
        } catch (Throwable $e) {
            self::assertInstanceOf($exceptionClass, $e);
        }
    }

    private static function cachedPasswordHash(DatabaseUserRepository $users, string $password): string
    {
        return self::$passwordHashCache[$password] ??= $users->hashPassword($password);
    }
}
