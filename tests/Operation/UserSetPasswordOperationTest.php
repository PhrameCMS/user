<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\UserSetPasswordOperation;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PHPUnit\Framework\TestCase;

final class UserSetPasswordOperationTest extends TestCase
{
    /** @var array<string, string> */
    private static array $passwordHashCache = [];

    public function testLiveExecutionByUsernameHashesPasswordUpdatesTimestampAndRevokesSessions(): void
    {
        $env = $this->createEnvironment();
        $user = $this->seedUser($env['users'], 'usr-1', 'alice', 'OldSecretPass123!');
        $session = $env['sessionManager']->loginWithPassword('alice', 'OldSecretPass123!');

        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:01:00+00:00', new DateTimeZone('UTC')));

        $newPassword = 'BrandNewStrongPassword#2026';
        $result = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: [
                'username' => 'alice',
                'password' => $newPassword,
            ],
            context: new ExecutionContext($this->writerActor(), 'corr-set-pw-1'),
        ));

        self::assertFalse($result->dryRun);
        self::assertSame('user:usr-1', $result->target);
        self::assertSame([
            'user_id' => 'usr-1',
            'username' => 'alice',
            'updated' => true,
            'password_updated' => true,
            'sessions_revoked' => true,
        ], $result->data);
        self::assertTrue(
            $env['validator']->validate($result->data, $env['operation']->metadata()->outputSchema)->isValid(),
        );
        self::assertSame([
            'before' => ['has_password' => true],
            'after' => [
                'has_password' => true,
                'password_changed' => true,
                'revoke_sessions' => true,
            ],
        ], $result->diff);
        self::assertNotNull($result->beforeHash);
        self::assertNotNull($result->afterHash);
        self::assertNotSame($result->beforeHash, $result->afterHash);

        $reloaded = $env['users']->findById('usr-1');
        self::assertNotNull($reloaded);
        self::assertSame($env['clock']->now()->getTimestamp(), $reloaded->updatedAt->getTimestamp());
        self::assertNotSame($user->passwordHash(), $reloaded->passwordHash());
        self::assertNotNull($reloaded->passwordHash());
        self::assertStringStartsWith('$argon2id$', $reloaded->passwordHash());

        // New password authenticates; old session was revoked
        $newSession = $env['sessionManager']->loginWithPassword('alice', $newPassword);
        self::assertSame('usr-1', $newSession->session->userId);

        try {
            $env['sessionManager']->authenticate($session->plaintextToken);
            self::fail('Expected previous session to be revoked after password reset.');
        } catch (TokenRevokedException) {
            $this->addToAssertionCount(1);
        }

        // Audit record must be recorded and never contain plaintext or Argon2id hash
        $audits = $env['audit']->recent(10);
        self::assertCount(1, $audits);
        self::assertSame(UserSetPasswordOperation::NAME, $audits[0]->operation);
        self::assertSame('user:usr-1', $audits[0]->target);
        self::assertTrue($audits[0]->success);
        $serializedAudit = json_encode($audits[0]->metadata, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($newPassword, $serializedAudit);
        self::assertStringNotContainsString($reloaded->passwordHash(), $serializedAudit);

        // Operation result diff and data must also never contain plaintext or hash
        $serializedResult = json_encode([$result->data, $result->diff], JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($newPassword, $serializedResult);
        self::assertStringNotContainsString($reloaded->passwordHash(), $serializedResult);
    }

    public function testLiveExecutionByUserIdAndKeepSessions(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-2', 'bob', 'InitialPass123!');
        $existingSession = $env['sessionManager']->loginWithPassword('bob', 'InitialPass123!');

        $result = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: [
                'user_id' => 'usr-2',
                'password' => 'UpdatedPass456!',
                'revoke_sessions' => false,
            ],
            context: new ExecutionContext($this->writerActor(), 'corr-set-pw-2'),
        ));

        self::assertSame([
            'user_id' => 'usr-2',
            'username' => 'bob',
            'updated' => true,
            'password_updated' => true,
            'sessions_revoked' => false,
        ], $result->data);
        self::assertSame([
            'before' => ['has_password' => true],
            'after' => [
                'has_password' => true,
                'password_changed' => true,
                'revoke_sessions' => false,
            ],
        ], $result->diff);

        // New password works AND existing session remains active
        $env['sessionManager']->loginWithPassword('bob', 'UpdatedPass456!');
        $authSession = $env['sessionManager']->authenticate($existingSession->plaintextToken);
        self::assertSame('usr-2', $authSession->actor->id());
    }

    public function testMatchingBothUserIdAndUsernameSucceeds(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-3', 'carol', null);

        $result = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: [
                'user_id' => 'usr-3',
                'username' => 'carol',
                'password' => 'FirstPassword123!',
            ],
            context: new ExecutionContext($this->writerActor(), 'corr-set-pw-3'),
        ));

        self::assertTrue($result->data['updated']);
        self::assertSame(['has_password' => false], $result->diff['before'] ?? null);
        $env['sessionManager']->loginWithPassword('carol', 'FirstPassword123!');
    }

    public function testDryRunValidatesAndPreviewsWithoutMutatingPasswordOrRevokingSessions(): void
    {
        $env = $this->createEnvironment();
        $originalUser = $this->seedUser($env['users'], 'usr-dry', 'dave', 'KeepThisPass123!');
        $session = $env['sessionManager']->loginWithPassword('dave', 'KeepThisPass123!');
        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:02:00+00:00', new DateTimeZone('UTC')));

        $result = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: [
                'username' => 'dave',
                'password' => 'WouldBeNewPass999!',
                'revoke_sessions' => true,
            ],
            context: new ExecutionContext($this->writerActor(), 'corr-set-pw-dry', dryRun: true),
        ));

        self::assertTrue($result->dryRun);
        self::assertSame([
            'user_id' => 'usr-dry',
            'username' => 'dave',
            'updated' => false,
            'password_updated' => false,
            'sessions_revoked' => false,
            'would_revoke_sessions' => true,
        ], $result->data);
        self::assertTrue(
            $env['validator']->validate($result->data, $env['operation']->metadata()->outputSchema)->isValid(),
        );
        self::assertSame([
            'before' => ['has_password' => true],
            'after' => [
                'has_password' => true,
                'password_changed' => true,
                'revoke_sessions' => true,
            ],
        ], $result->diff);
        self::assertNotNull($result->beforeHash);
        self::assertNotNull($result->afterHash);
        self::assertNotSame($result->beforeHash, $result->afterHash);

        $reloaded = $env['users']->findById('usr-dry');
        self::assertNotNull($reloaded);
        self::assertSame($originalUser->passwordHash(), $reloaded->passwordHash());
        self::assertSame($originalUser->updatedAt->getTimestamp(), $reloaded->updatedAt->getTimestamp());

        // Existing session is still valid
        $auth = $env['sessionManager']->authenticate($session->plaintextToken);
        self::assertSame('usr-dry', $auth->actor->id());
    }

    public function testValidationAndNotFoundErrors(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-a', 'alice', 'Password123!');
        $this->seedUser($env['users'], 'usr-b', 'bob', 'Password123!');
        $actor = $this->writerActor();

        // Missing both user_id and username
        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: ['password' => 'ValidPassword123!'],
                context: new ExecutionContext($actor, 'corr-val-1'),
            ));
            self::fail('Expected ValidationException when both user_id and username are missing.');
        } catch (ValidationException $e) {
            self::assertStringContainsString('user_id', $e->getMessage());
        }

        // Mismatched user_id and username
        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: ['user_id' => 'usr-a', 'username' => 'bob', 'password' => 'ValidPassword123!'],
                context: new ExecutionContext($actor, 'corr-val-2'),
            ));
            self::fail('Expected ValidationException when user_id and username do not match.');
        } catch (ValidationException $e) {
            self::assertStringContainsString('does not match', $e->getMessage());
        }

        // Password too short (< 8 chars) is rejected, while exact 8-char boundary succeeds
        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: ['username' => 'alice', 'password' => 'short7!'],
                context: new ExecutionContext($actor, 'corr-val-3'),
            ));
            self::fail('Expected ValidationException for short password.');
        } catch (ValidationException) {
            $this->addToAssertionCount(1);
        }

        $boundaryResult = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['username' => 'alice', 'password' => 'exact8!!'],
            context: new ExecutionContext($actor, 'corr-val-exact8'),
        ));
        self::assertTrue($boundaryResult->data['password_updated']);
        self::assertSame('usr-a', $env['sessionManager']->loginWithPassword('alice', 'exact8!!')->session->userId);

        // Unknown username
        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: ['username' => 'nobody', 'password' => 'ValidPassword123!'],
                context: new ExecutionContext($actor, 'corr-val-4'),
            ));
            self::fail('Expected UserException for unknown username.');
        } catch (UserException $e) {
            self::assertStringContainsString('nobody', $e->getMessage());
        }

        // Unknown user_id
        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: ['user_id' => 'usr-missing', 'password' => 'ValidPassword123!'],
                context: new ExecutionContext($actor, 'corr-val-5'),
            ));
            self::fail('Expected UserException for unknown user_id.');
        } catch (UserException $e) {
            self::assertStringContainsString('usr-missing', $e->getMessage());
        }

        // Direct call validation guards (bypassing JsonSchemaValidator)
        try {
            $env['operation']->execute(
                ['username' => 'alice', 'password' => '1234567'],
                new ExecutionContext($actor, 'corr-direct-1'),
            );
            self::fail('Expected ValidationException for short password on direct execute.');
        } catch (ValidationException) {
            $this->addToAssertionCount(1);
        }

        try {
            $env['operation']->execute(
                ['username' => 'alice', 'password' => 'ValidPassword123!', 'revoke_sessions' => 'yes'],
                new ExecutionContext($actor, 'corr-direct-2'),
            );
            self::fail('Expected ValidationException for non-boolean revoke_sessions.');
        } catch (ValidationException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testAuthorizationDeniedWithoutUserWritePermission(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'alice', 'OldSecretPass123!');

        $readerOnly = new AuthenticatedActor('agent-reader', ActorType::Agent, ['user.read']);

        try {
            $env['bus']->execute(new OperationRequest(
                operation: UserSetPasswordOperation::NAME,
                input: [
                    'username' => 'alice',
                    'password' => 'HijackPassword123!',
                ],
                context: new ExecutionContext($readerOnly, 'corr-auth-deny'),
            ));
            self::fail('Expected AuthorizationException when actor lacks user.write.');
        } catch (AuthorizationException $e) {
            self::assertSame(['user.write'], $e->requiredPermissions());
        }
    }

    public function testPrivilegeDominancePreventsResettingHigherPrivilegedUserPasswords(): void
    {
        $env = $this->createEnvironment();
        $now = $env['clock']->now();

        $env['roles']->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $env['roles']->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.write', 'user.admin']));
        $env['roles']->save(new Role('role-writer', 'writer', 'User Writer', ['user.write']));
        $env['roles']->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));

        $superUser = new User('usr-super', 'super', 'super@example.com', true, ['role-super'], $now, $now, self::cachedPasswordHash('SuperSecret123!'));
        $inactiveSuper = new User('usr-super-off', 'super_off', 'super_off@example.com', false, ['role-super'], $now, $now, self::cachedPasswordHash('SuperOff123!'));
        $uadminUser = new User('usr-uadmin', 'uadmin', 'uadmin@example.com', true, ['role-uadmin'], $now, $now, self::cachedPasswordHash('UadminSecret123!'));
        $writerUser = new User('usr-writer', 'writer', 'writer@example.com', true, ['role-writer'], $now, $now, self::cachedPasswordHash('WriterSecret123!'));
        $editorUser = new User('usr-editor', 'editor', 'editor@example.com', true, ['role-editor'], $now, $now, self::cachedPasswordHash('EditorSecret123!'));

        foreach ([$superUser, $inactiveSuper, $uadminUser, $writerUser, $editorUser] as $u) {
            $env['users']->save($u);
        }

        $superSession = $env['sessionManager']->loginWithPassword('super', 'SuperSecret123!');

        $humanWriter = new AuthenticatedActor('usr-writer', ActorType::Human, roleIds: ['role-writer']);
        $agentWriter = new AuthenticatedActor('tok-writer', ActorType::Agent, scopes: ['user.write'], onBehalfOf: 'usr-super');
        $humanUadmin = new AuthenticatedActor('usr-uadmin', ActorType::Human, roleIds: ['role-uadmin']);
        $superActor = new AuthenticatedActor('usr-super', ActorType::Human, roleIds: ['role-super']);

        // 1. user.write-only actors (human & agent) are denied on active super-admin, inactive super-admin, user.admin, and editor
        foreach ([$humanWriter, $agentWriter] as $writer) {
            foreach (['usr-super', 'usr-super-off', 'usr-uadmin', 'usr-editor'] as $targetId) {
                foreach ([false, true] as $dryRun) {
                    try {
                        $env['bus']->execute(new OperationRequest(
                            operation: UserSetPasswordOperation::NAME,
                            input: ['user_id' => $targetId, 'password' => 'HijackPass123!'],
                            context: new ExecutionContext($writer, 'corr-pw-deny', dryRun: $dryRun),
                        ));
                        self::fail(sprintf('Expected AuthorizationException for writer targeting "%s".', $targetId));
                    } catch (AuthorizationException $e) {
                        self::assertSame(['user.write'], $e->requiredPermissions());
                    }
                }
            }
        }

        // Super-admin's password hash and active session remain completely untouched
        self::assertSame($superUser->passwordHash(), $env['users']->findById('usr-super')?->passwordHash());
        self::assertSame('usr-super', $env['sessionManager']->authenticate($superSession->plaintextToken)->actor->id());

        // 2. user.admin (without '*') is denied on super-admin, but succeeds on writer user (dryRun & live)
        foreach ([false, true] as $dryRun) {
            try {
                $env['bus']->execute(new OperationRequest(
                    operation: UserSetPasswordOperation::NAME,
                    input: ['user_id' => 'usr-super', 'password' => 'EscalatedPass123!'],
                    context: new ExecutionContext($humanUadmin, 'corr-uadmin-super-deny', dryRun: $dryRun),
                ));
                self::fail('Expected AuthorizationException when user.admin targets super-admin.');
            } catch (AuthorizationException) {
                $this->addToAssertionCount(1);
            }
        }

        $uadminDry = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['user_id' => 'usr-writer', 'password' => 'ResetByUadmin123!'],
            context: new ExecutionContext($humanUadmin, 'corr-uadmin-writer-dry', dryRun: true),
        ));
        self::assertTrue($uadminDry->dryRun);
        self::assertFalse($uadminDry->data['password_updated']);

        $uadminLive = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['user_id' => 'usr-writer', 'password' => 'ResetByUadmin123!'],
            context: new ExecutionContext($humanUadmin, 'corr-uadmin-writer-live'),
        ));
        self::assertTrue($uadminLive->data['password_updated']);

        // 3. Human user.write actor CAN reset their own password (same effective permissions)
        $selfReset = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['user_id' => 'usr-writer', 'password' => 'SelfNewPass123!'],
            context: new ExecutionContext($humanWriter, 'corr-self-pw-reset'),
        ));
        self::assertTrue($selfReset->data['password_updated']);

        // 4. Super-admin (*) succeeds on super-admin (dryRun & live)
        $superDry = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['user_id' => 'usr-super', 'password' => 'NewSuperPass123!'],
            context: new ExecutionContext($superActor, 'corr-super-pw-dry', dryRun: true),
        ));
        self::assertTrue($superDry->dryRun);

        $superLive = $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['user_id' => 'usr-super', 'password' => 'NewSuperPass123!'],
            context: new ExecutionContext($superActor, 'corr-super-pw-live'),
        ));
        self::assertTrue($superLive->data['password_updated']);

        // 5. Trusted System actor succeeds on direct execution against super-admin
        $sysReset = $env['operation']->execute(
            ['user_id' => 'usr-super', 'password' => 'SystemResetPass123!'],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'corr-sys-pw'),
        );
        self::assertTrue($sysReset->data['password_updated']);
    }

    public function testPendingOneTimeLoginTokensRevokedOnLiveResetAndUntouchedOnDryRunOrKeepSessions(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-alice', 'alice', 'InitialPass123!');
        $this->seedUser($env['users'], 'usr-bob', 'bob', 'InitialPass123!');

        $aliceLoginToken = $env['oneTimeLoginManager']->issue('usr-alice', OneTimeLoginPurpose::Login, ttlSeconds: 3600);
        $aliceResetToken = $env['oneTimeLoginManager']->issue('usr-alice', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 3600);
        $bobLoginToken = $env['oneTimeLoginManager']->issue('usr-bob', OneTimeLoginPurpose::Login, ttlSeconds: 3600);

        // 1. dryRun: true leaves all pending OTL tokens untouched
        $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['username' => 'alice', 'password' => 'DryRunPass123!', 'revoke_sessions' => true],
            context: new ExecutionContext($this->writerActor(), 'corr-otl-dry', dryRun: true),
        ));
        self::assertSame($aliceLoginToken->token->id, $env['oneTimeLoginManager']->peek($aliceLoginToken->plaintextToken)->id);
        self::assertSame($aliceResetToken->token->id, $env['oneTimeLoginManager']->peek($aliceResetToken->plaintextToken)->id);

        // 2. Live execution with revoke_sessions: false leaves pending OTL tokens untouched
        $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['username' => 'alice', 'password' => 'KeepSessionPass123!', 'revoke_sessions' => false],
            context: new ExecutionContext($this->writerActor(), 'corr-otl-keep'),
        ));
        self::assertSame($aliceLoginToken->token->id, $env['oneTimeLoginManager']->peek($aliceLoginToken->plaintextToken)->id);
        self::assertSame($aliceResetToken->token->id, $env['oneTimeLoginManager']->peek($aliceResetToken->plaintextToken)->id);

        // 3. Live execution with revoke_sessions: true revokes all pending OTL tokens for target user only
        $env['bus']->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: ['username' => 'alice', 'password' => 'RevokeAllPass123!'],
            context: new ExecutionContext($this->writerActor(), 'corr-otl-revoke'),
        ));

        foreach ([$aliceLoginToken, $aliceResetToken] as $revokedToken) {
            try {
                $env['oneTimeLoginManager']->redeem($revokedToken->plaintextToken);
                self::fail('Expected TokenRevokedException after password reset.');
            } catch (TokenRevokedException) {
                $this->addToAssertionCount(1);
            }
        }

        // Bob's pending token must remain untouched
        self::assertSame($bobLoginToken->token->id, $env['oneTimeLoginManager']->peek($bobLoginToken->plaintextToken)->id);
    }

    /**
     * @return array{
     *     clock: FixedClock,
     *     users: DatabaseUserRepository,
     *     roles: DatabaseRoleRepository,
     *     sessions: DatabaseSessionRepository,
     *     oneTimeTokens: DatabaseOneTimeLoginTokenRepository,
     *     oneTimeLoginManager: OneTimeLoginManager,
     *     sessionManager: SessionManager,
     *     audit: DatabaseAuditLogger,
     *     operation: UserSetPasswordOperation,
     *     validator: JsonSchemaValidator,
     *     bus: OperationBus,
     * }
     */
    private function createEnvironment(): array
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();

        $clock = new FixedClock(new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC')));
        $users = new DatabaseUserRepository($connection);
        $roles = new DatabaseRoleRepository($connection);
        $sessions = new DatabaseSessionRepository($connection);
        $oneTimeTokens = new DatabaseOneTimeLoginTokenRepository($connection);
        $audit = new DatabaseAuditLogger($connection);
        $sessionManager = new SessionManager($sessions, $users, $clock);
        $oneTimeLoginManager = new OneTimeLoginManager($oneTimeTokens, $sessions, $users, $clock, $audit);
        $operation = new UserSetPasswordOperation($users, $roles, $sessions, $clock, $oneTimeTokens);
        $validator = new JsonSchemaValidator();
        $registry = new OperationRegistry([$operation]);
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new RbacPolicyEnforcer($roles, $users),
            schemaValidator: $validator,
            auditLogger: $audit,
        );

        return [
            'clock' => $clock,
            'users' => $users,
            'roles' => $roles,
            'sessions' => $sessions,
            'oneTimeTokens' => $oneTimeTokens,
            'oneTimeLoginManager' => $oneTimeLoginManager,
            'sessionManager' => $sessionManager,
            'audit' => $audit,
            'operation' => $operation,
            'validator' => $validator,
            'bus' => $bus,
        ];
    }

    private function seedUser(DatabaseUserRepository $users, string $id, string $username, ?string $password): User
    {
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $user = new User(
            id: $id,
            username: $username,
            email: $username . '@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $password !== null ? self::cachedPasswordHash($password) : null,
        );
        $users->save($user);

        return $user;
    }

    private static function cachedPasswordHash(string $password): string
    {
        return self::$passwordHashCache[$password] ??= password_hash($password, PASSWORD_ARGON2ID);
    }

    private function writerActor(): AuthenticatedActor
    {
        return new AuthenticatedActor('agent-writer', ActorType::Agent, ['user.write']);
    }
}
