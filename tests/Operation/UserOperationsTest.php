<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\IdempotencyStoreInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Contract\SchemaValidatorInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\DomainErrorCategory;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Database\Driver\DbalConnection;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\InvalidUserStateException;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\AgentTokenCreateOperation;
use PhrameCms\User\Operation\AgentTokenListOperation;
use PhrameCms\User\Operation\AgentTokenRevokeOperation;
use PhrameCms\User\Operation\AuditListOperation;
use PhrameCms\User\Operation\OperationSupport;
use PhrameCms\User\Operation\RoleCreateOperation;
use PhrameCms\User\Operation\RoleDeleteOperation;
use PhrameCms\User\Operation\RoleListOperation;
use PhrameCms\User\Operation\RoleUpdateOperation;
use PhrameCms\User\Operation\UserAssignRoleOperation;
use PhrameCms\User\Operation\UserCreateOperation;
use PhrameCms\User\Operation\UserListOperation;
use PhrameCms\User\Operation\UserRevokeRoleOperation;
use PhrameCms\User\Operation\UserSetPasswordOperation;
use PhrameCms\User\Operation\UserUpdateOperation;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\Tests\Support\SpyLoggerChannelFactory;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Container\ContainerInterface;

final class UserOperationsTest extends TestCase
{
    public function testEndToEndAdminWorkflowAgentTokenEnforcementAndZeroSecretLeakage(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $tokens = $this->getService($container, AgentTokenRepositoryInterface::class);
        $authenticator = $this->getService($container, TokenAuthenticatorInterface::class);
        $connection = $this->getService($container, ConnectionInterface::class);

        // Seed an admin role and admin user so RbacPolicyEnforcer resolves human role permissions from DB
        $now = $clock->now();
        $roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $users->save(new User('usr-admin', 'root', 'root@example.com', true, ['role-admin'], $now, $now));

        $adminActor = new AuthenticatedActor('usr-admin', ActorType::Human);
        $guestActor = new AuthenticatedActor('usr-guest', ActorType::Human);

        // 1. Unauthorized actor is blocked & audited (success: false)
        try {
            $bus->execute(new OperationRequest(
                operation: 'agent_token.create',
                input: ['name' => 'rogue-bot', 'scopes' => ['*']],
                context: new ExecutionContext($guestActor, 'corr-unauth'),
            ));
            self::fail('Expected AuthorizationException for unauthorized guest.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }

        // 2. Authorized admin creates a role, creates a user with secret password, and assigns a role
        $roleResult = $bus->execute(new OperationRequest(
            operation: 'role.create',
            input: [
                'id' => 'role-editor',
                'name' => 'editor',
                'label' => 'Content Editor',
                'permissions' => ['user.read', 'entity.article.write'],
            ],
            context: new ExecutionContext($adminActor, 'corr-role-create'),
        ));
        self::assertTrue($roleResult->data['created'] ?? false);
        self::assertSame('role:role-editor', $roleResult->target);
        self::assertNotNull($roleResult->afterHash);

        $secretPassword = 'Correct-Horse-Battery-Staple-99!';
        $userResult = $bus->execute(new OperationRequest(
            operation: 'user.create',
            input: [
                'id' => 'usr-alice',
                'username' => 'alice',
                'email' => 'alice@example.com',
                'password' => $secretPassword,
            ],
            context: new ExecutionContext($adminActor, 'corr-user-create'),
        ));
        self::assertTrue($userResult->data['created'] ?? false);
        self::assertSame('user:usr-alice', $userResult->target);
        self::assertNull($userResult->beforeHash);
        self::assertIsString($userResult->afterHash);
        self::assertStringStartsWith('sha256:', $userResult->afterHash);
        self::assertSame(71, strlen($userResult->afterHash));
        self::assertSame(['before' => null, 'after' => $userResult->data['user']], $userResult->diff);
        /** @var array{active: bool} $createdUserData */
        $createdUserData = $userResult->data['user'];
        self::assertTrue($createdUserData['active']);
        self::assertStringNotContainsString($secretPassword, json_encode($userResult->data, JSON_THROW_ON_ERROR));

        $assignResult = $bus->execute(new OperationRequest(
            operation: 'user.assign_role',
            input: ['user_id' => 'usr-alice', 'role_id' => 'role-editor'],
            context: new ExecutionContext($adminActor, 'corr-assign-role'),
        ));
        self::assertTrue($assignResult->data['assigned'] ?? false);
        self::assertSame(['role-editor'], $assignResult->data['role_ids'] ?? null);
        self::assertSame(['before' => ['role_ids' => []], 'after' => ['role_ids' => ['role-editor']]], $assignResult->diff);
        self::assertIsString($assignResult->beforeHash);
        self::assertStringStartsWith('sha256:', $assignResult->beforeHash);
        self::assertIsString($assignResult->afterHash);
        self::assertStringStartsWith('sha256:', $assignResult->afterHash);

        // Idempotent re-assignment reports assigned: false
        $reassignResult = $bus->execute(new OperationRequest(
            operation: 'user.assign_role',
            input: ['user_id' => 'usr-alice', 'role_id' => 'role-editor'],
            context: new ExecutionContext($adminActor, 'corr-reassign-role'),
        ));
        self::assertFalse($reassignResult->data['assigned'] ?? true);

        // 3. Authorized admin creates a scoped AI agent token (with on_behalf_of pointing to admin!)
        $tokenCreateResult = $bus->execute(new OperationRequest(
            operation: 'agent_token.create',
            input: [
                'id' => 'tok-reader',
                'name' => 'reader-agent',
                'scopes' => ['user.read', 'audit.read'],
                'on_behalf_of' => 'usr-admin',
                'expires_at' => '2026-11-24T12:00:00+00:00',
            ],
            context: new ExecutionContext($adminActor, 'corr-token-create'),
        ));

        self::assertTrue($tokenCreateResult->data['issued'] ?? false);
        $plaintextToken = $tokenCreateResult->data['plaintext_token'] ?? null;
        self::assertIsString($plaintextToken);
        self::assertStringStartsWith('phm_agent_', $plaintextToken);

        // Authenticate the newly issued token -> Agent actor scoped ONLY to user.read & audit.read
        $agentActor = $authenticator->authenticate($plaintextToken, 'sess-agent-1');
        self::assertSame('tok-reader', $agentActor->id());
        self::assertSame(ActorType::Agent, $agentActor->type());
        self::assertSame('usr-admin', $agentActor->onBehalfOf());

        // 4. Scoped agent executes permitted operations (user.list, audit.list)
        $usersListResult = $bus->execute(new OperationRequest(
            operation: 'user.list',
            input: ['limit' => 10, 'offset' => 0],
            context: new ExecutionContext($agentActor, 'corr-agent-list-users'),
        ));
        self::assertFalse($usersListResult->dryRun);
        self::assertSame(2, $usersListResult->data['count'] ?? null);
        self::assertSame(10, $usersListResult->data['limit'] ?? null);
        self::assertSame(0, $usersListResult->data['offset'] ?? null);
        /** @var list<array<string, mixed>> $listedUsers */
        $listedUsers = $usersListResult->data['users'];
        self::assertIsArray($listedUsers[0]);
        self::assertArrayHasKey('username', $listedUsers[0]);
        self::assertStringNotContainsString($secretPassword, json_encode($usersListResult->data, JSON_THROW_ON_ERROR));

        // 5. Scoped agent is DENIED unpermitted operation (user.create) even though onBehalfOf is admin!
        try {
            $bus->execute(new OperationRequest(
                operation: 'user.create',
                input: ['username' => 'escalated', 'email' => 'esc@example.com'],
                context: new ExecutionContext($agentActor, 'corr-agent-escalate'),
            ));
            self::fail('Expected AuthorizationException when agent lacks user.write scope.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }

        // 6. Verify agent_token.list & role.list return serialized array entries and never expose secrets
        $rolesListResult = $bus->execute(new OperationRequest(
            operation: 'role.list',
            input: [],
            context: new ExecutionContext($adminActor, 'corr-role-list-all'),
        ));
        self::assertFalse($rolesListResult->dryRun);
        self::assertSame(2, $rolesListResult->data['count'] ?? null);
        /** @var list<array<string, mixed>> $listedRoles */
        $listedRoles = $rolesListResult->data['roles'];
        self::assertIsArray($listedRoles[0]);
        self::assertSame('admin', $listedRoles[0]['name'] ?? null);

        $tokenListResult = $bus->execute(new OperationRequest(
            operation: 'agent_token.list',
            input: [],
            context: new ExecutionContext($adminActor, 'corr-token-list'),
        ));
        self::assertFalse($tokenListResult->dryRun);
        self::assertSame(1, $tokenListResult->data['count'] ?? null);
        /** @var list<array<string, mixed>> $listedTokens */
        $listedTokens = $tokenListResult->data['tokens'];
        self::assertIsArray($listedTokens[0]);
        self::assertSame('tok-reader', $listedTokens[0]['id'] ?? null);
        $tokenListJson = json_encode($tokenListResult->data, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($plaintextToken, $tokenListJson);
        self::assertStringNotContainsString(hash('sha256', $plaintextToken), $tokenListJson);

        // 7. Verify raw audit table AND audit.list contain ZERO plaintext passwords or tokens
        $auditRows = $connection->query()
            ->table(UserSchemaInstaller::TABLE_AUDIT_LOG)
            ->get();
        self::assertNotEmpty($auditRows);
        $rawAuditDump = json_encode($auditRows, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretPassword, $rawAuditDump);
        self::assertStringNotContainsString($plaintextToken, $rawAuditDump);

        $rawUsersDump = json_encode(
            $connection->query()->table(UserSchemaInstaller::TABLE_USERS)->get(),
            JSON_THROW_ON_ERROR,
        );
        self::assertStringNotContainsString($secretPassword, $rawUsersDump);

        $rawTokensDump = json_encode(
            $connection->query()->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)->get(),
            JSON_THROW_ON_ERROR,
        );
        self::assertStringNotContainsString($plaintextToken, $rawTokensDump);

        // Query audit.list via OperationBus (both unfiltered and filtered)
        $auditListAll = $bus->execute(new OperationRequest(
            operation: 'audit.list',
            input: ['limit' => 20],
            context: new ExecutionContext($agentActor, 'corr-audit-list'),
        ));
        $auditListJson = json_encode($auditListAll->data, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretPassword, $auditListJson);
        self::assertStringNotContainsString($plaintextToken, $auditListJson);

        $failedAgentAudits = $bus->execute(new OperationRequest(
            operation: 'audit.list',
            input: ['actor_id' => 'tok-reader', 'operation' => 'user.create'],
            context: new ExecutionContext($agentActor, 'corr-audit-filter'),
        ));
        self::assertFalse($failedAgentAudits->dryRun);
        self::assertSame(1, $failedAgentAudits->data['count'] ?? null);
        /** @var list<array<string, mixed>> $filteredRecords */
        $filteredRecords = $failedAgentAudits->data['records'];
        self::assertIsString($filteredRecords[0]['id'] ?? null);
        self::assertIsString($filteredRecords[0]['occurred_at'] ?? null);
        self::assertSame('agent', $filteredRecords[0]['actor_type'] ?? null);
        self::assertSame('sess-agent-1', $filteredRecords[0]['session_id'] ?? null);
        self::assertSame('user.create', $filteredRecords[0]['operation'] ?? null);
        self::assertArrayHasKey('target', $filteredRecords[0]);
        self::assertNull($filteredRecords[0]['target']);
        self::assertFalse($filteredRecords[0]['dry_run'] ?? true);
        self::assertFalse($filteredRecords[0]['success'] ?? true);
        self::assertArrayHasKey('before_hash', $filteredRecords[0]);
        self::assertNull($filteredRecords[0]['before_hash']);
        self::assertArrayHasKey('after_hash', $filteredRecords[0]);
        self::assertNull($filteredRecords[0]['after_hash']);
        self::assertSame('corr-agent-escalate', $filteredRecords[0]['correlation_id'] ?? null);
        self::assertIsArray($filteredRecords[0]['metadata'] ?? null);
        self::assertSame('tok-reader', $filteredRecords[0]['actor_id'] ?? null);
        self::assertSame('usr-admin', $filteredRecords[0]['on_behalf_of'] ?? null);

        // 8. Admin revokes the agent token; subsequent authentication is rejected
        $revokeResult = $bus->execute(new OperationRequest(
            operation: 'agent_token.revoke',
            input: ['token_id' => 'tok-reader'],
            context: new ExecutionContext($adminActor, 'corr-token-revoke'),
        ));
        self::assertTrue($revokeResult->data['revoked'] ?? false);
        self::assertSame('agent_token:tok-reader', $revokeResult->target);
        self::assertIsArray($revokeResult->diff);
        /** @var array{before: array<string, mixed>, after: array<string, mixed>} $revokeDiff */
        $revokeDiff = $revokeResult->diff;
        self::assertArrayHasKey('revoked_at', $revokeDiff['before']);
        self::assertNull($revokeDiff['before']['revoked_at']);
        self::assertNotNull($revokeDiff['after']['revoked_at'] ?? null);
        self::assertNotNull($tokens->findById('tok-reader')?->revokedAt);

        // Idempotent second revoke returns revoked: false
        $reRevokeResult = $bus->execute(new OperationRequest(
            operation: 'agent_token.revoke',
            input: ['token_id' => 'tok-reader'],
            context: new ExecutionContext($adminActor, 'corr-token-rerevoke'),
        ));
        self::assertFalse($reRevokeResult->data['revoked'] ?? true);

        $this->expectException(TokenRevokedException::class);
        $authenticator->authenticate($plaintextToken);
    }

    public function testDryRunBehaviorOnAllMutatingAndReadOnlyOperations(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $tokens = $this->getService($container, AgentTokenRepositoryInterface::class);
        $audits = $this->getService($container, AuditRepositoryInterface::class);

        $now = $clock->now();
        $roles->save(new Role('role-existing', 'viewer', 'Viewer', ['user.read']));
        $users->save(new User('usr-existing', 'bob', 'bob@example.com', true, [], $now, $now));

        $superAdmin = new AuthenticatedActor('sys-admin', ActorType::Human, scopes: ['*']);

        // 1. role.create dry_run: true
        $roleDry = $bus->execute(new OperationRequest(
            operation: 'role.create',
            input: ['name' => 'moderator', 'label' => 'Moderator', 'permissions' => ['user.read']],
            context: new ExecutionContext($superAdmin, 'dry-role', dryRun: true),
        ));
        self::assertTrue($roleDry->dryRun);
        self::assertFalse($roleDry->data['created'] ?? true);
        self::assertNull($roles->findByName('moderator'));
        self::assertSame('role:role_preview', $roleDry->target);
        self::assertNotNull($roleDry->diff);

        // 2. user.create dry_run: true
        $userDry = $bus->execute(new OperationRequest(
            operation: 'user.create',
            input: [
                'username' => 'charlie',
                'email' => 'charlie@example.com',
                'password' => 'dry-run-secret',
                'active' => false,
                'role_ids' => ['role-existing'],
            ],
            context: new ExecutionContext($superAdmin, 'dry-user', dryRun: true),
        ));
        self::assertTrue($userDry->dryRun);
        self::assertFalse($userDry->data['created'] ?? true);
        self::assertNull($users->findByUsername('charlie'));
        self::assertSame('user:usr_preview', $userDry->target);
        self::assertStringNotContainsString('dry-run-secret', json_encode($userDry->data, JSON_THROW_ON_ERROR));

        // 3. user.assign_role dry_run: true
        $assignDry = $bus->execute(new OperationRequest(
            operation: 'user.assign_role',
            input: ['user_id' => 'usr-existing', 'role_id' => 'role-existing'],
            context: new ExecutionContext($superAdmin, 'dry-assign', dryRun: true),
        ));
        self::assertTrue($assignDry->dryRun);
        self::assertFalse($assignDry->data['assigned'] ?? true);
        self::assertSame(['role-existing'], $assignDry->data['role_ids'] ?? null);
        self::assertSame([], $users->findById('usr-existing')?->roleIds);
        self::assertNotNull($assignDry->beforeHash);
        self::assertNotNull($assignDry->afterHash);
        self::assertNotSame($assignDry->beforeHash, $assignDry->afterHash);

        // 4. agent_token.create dry_run: true (no plaintext_token, nothing persisted)
        $tokenCreateDry = $bus->execute(new OperationRequest(
            operation: 'agent_token.create',
            input: [
                'name' => 'dry-bot',
                'scopes' => ['user.read'],
                'on_behalf_of' => 'usr-existing',
                'expires_at' => '2026-12-01T00:00:00+00:00',
            ],
            context: new ExecutionContext($superAdmin, 'dry-token-create', dryRun: true),
        ));
        self::assertTrue($tokenCreateDry->dryRun);
        self::assertFalse($tokenCreateDry->data['issued'] ?? true);
        self::assertArrayNotHasKey('plaintext_token', $tokenCreateDry->data);
        self::assertSame('agent_token:tok_preview', $tokenCreateDry->target);
        self::assertSame([], $tokens->list());

        // Create a real token, then test agent_token.revoke dry_run: true
        $liveToken = $bus->execute(new OperationRequest(
            operation: 'agent_token.create',
            input: ['id' => 'tok-live', 'name' => 'live-bot', 'scopes' => ['user.read']],
            context: new ExecutionContext($superAdmin, 'live-token-create'),
        ));
        self::assertTrue($liveToken->data['issued'] ?? false);

        // 5. agent_token.revoke dry_run: true
        $revokeDry = $bus->execute(new OperationRequest(
            operation: 'agent_token.revoke',
            input: ['token_id' => 'tok-live'],
            context: new ExecutionContext($superAdmin, 'dry-token-revoke', dryRun: true),
        ));
        self::assertTrue($revokeDry->dryRun);
        self::assertFalse($revokeDry->data['revoked'] ?? true);
        self::assertNull($tokens->findById('tok-live')?->revokedAt);
        self::assertNotNull($revokeDry->beforeHash);
        self::assertNotNull($revokeDry->afterHash);

        // Verify audit records captured dryRun: true flags accurately
        $recent = $audits->recent(limit: 10);
        self::assertCount(6, $recent);
        self::assertTrue($recent[0]->dryRun);

        // Non-mutating operations reject dryRun: true via OperationBus
        foreach (['user.list', 'role.list', 'agent_token.list', 'audit.list'] as $readOp) {
            try {
                $bus->execute(new OperationRequest(
                    operation: $readOp,
                    input: [],
                    context: new ExecutionContext($superAdmin, 'dry-read-' . $readOp, dryRun: true),
                ));
                self::fail(sprintf('Expected ValidationException for dryRun on "%s".', $readOp));
            } catch (ValidationException $e) {
                self::assertStringContainsString('does not support dry-run', $e->getMessage());
            }
        }
    }

    public function testValidationAndDomainErrorEdgeCasesAcrossAllOperations(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();
        $bus = $this->getService($container, OperationBus::class);
        $admin = new AuthenticatedActor('sys-admin', ActorType::Human, scopes: ['*']);

        // Create baseline role, user, and token
        $bus->execute(new OperationRequest(
            'role.create',
            ['id' => 'r1', 'name' => 'editor', 'label' => 'Editor', 'permissions' => ['user.read']],
            new ExecutionContext($admin, 'c1'),
        ));
        $bus->execute(new OperationRequest(
            'user.create',
            ['id' => 'u1', 'username' => 'alice', 'email' => 'alice@example.com'],
            new ExecutionContext($admin, 'c2'),
        ));
        $bus->execute(new OperationRequest(
            'agent_token.create',
            ['id' => 't1', 'name' => 'bot', 'scopes' => ['user.read']],
            new ExecutionContext($admin, 'c3'),
        ));

        // Pagination & role.list
        $rolePage = $bus->execute(new OperationRequest(
            'role.list',
            ['limit' => 1, 'offset' => 0],
            new ExecutionContext($admin, 'c-role-list'),
        ));
        self::assertSame(1, $rolePage->data['count'] ?? null);

        // Invalid email
        $this->assertThrowsValidation($bus, 'user.create', [
            'username' => 'bad-email',
            'email' => 'not-an-email',
        ], $admin);

        // Blank username
        $this->assertThrowsValidation($bus, 'user.create', [
            'username' => '   ',
            'email' => 'valid@example.com',
        ], $admin);

        // Unknown role_id in user.create
        $this->assertThrowsValidation($bus, 'user.create', [
            'username' => 'dave',
            'email' => 'dave@example.com',
            'role_ids' => ['missing-role'],
        ], $admin);

        // Duplicate username (live and dry-run)
        foreach ([false, true] as $dryRun) {
            $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin, $dryRun): void {
                $bus->execute(new OperationRequest(
                    'user.create',
                    ['username' => 'alice', 'email' => 'alice2@example.com'],
                    new ExecutionContext($admin, 'c-dup-username-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });
        }

        // Duplicate user ID (live and dry-run)
        foreach ([false, true] as $dryRun) {
            $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin, $dryRun): void {
                $bus->execute(new OperationRequest(
                    'user.create',
                    ['id' => 'u1', 'username' => 'alice2', 'email' => 'alice2@example.com'],
                    new ExecutionContext($admin, 'c-dup-userid-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });
        }

        // Duplicate email (case-insensitive) rejected on both dry-run and live user.create
        foreach ([true, false] as $dryRun) {
            $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin, $dryRun): void {
                $bus->execute(new OperationRequest(
                    'user.create',
                    ['username' => 'alice_dup_email', 'email' => '  Alice@Example.COM  '],
                    new ExecutionContext($admin, 'c-dup-email-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });
        }

        // Mixed-case email is canonicalized to lowercase on user.create (dry-run and live)
        $mixedDry = $bus->execute(new OperationRequest(
            'user.create',
            ['username' => 'mixed_case', 'email' => '  Mixed.Case@Example.COM  '],
            new ExecutionContext($admin, 'c-mixed-email-dry', dryRun: true),
        ));
        /** @var array{email: string} $mixedDryUser */
        $mixedDryUser = $mixedDry->data['user'];
        self::assertSame('mixed.case@example.com', $mixedDryUser['email']);

        $mixedLive = $bus->execute(new OperationRequest(
            'user.create',
            ['username' => 'mixed_case', 'email' => '  Mixed.Case@Example.COM  '],
            new ExecutionContext($admin, 'c-mixed-email-live'),
        ));
        /** @var array{email: string} $mixedLiveUser */
        $mixedLiveUser = $mixedLive->data['user'];
        self::assertSame('mixed.case@example.com', $mixedLiveUser['email']);
        $usersRepo = $this->getService($container, UserRepositoryInterface::class);
        self::assertSame('mixed.case@example.com', $usersRepo->findByEmail('MIXED.CASE@EXAMPLE.COM')?->email);

        // user.assign_role missing user / missing role
        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.assign_role',
                ['user_id' => 'missing-user', 'role_id' => 'r1'],
                new ExecutionContext($admin, 'c-missing-user'),
            ));
        });

        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'user.assign_role',
                ['user_id' => 'u1', 'role_id' => 'missing-role'],
                new ExecutionContext($admin, 'c-missing-role'),
            ));
        });

        // role.create duplicate id / duplicate name (live and dry-run) / blank label
        foreach ([false, true] as $dryRun) {
            $this->assertThrows(UserException::class, static function () use ($bus, $admin, $dryRun): void {
                $bus->execute(new OperationRequest(
                    'role.create',
                    ['id' => 'r1', 'name' => 'other', 'label' => 'Other'],
                    new ExecutionContext($admin, 'c-dup-role-id-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });

            $this->assertThrows(UserException::class, static function () use ($bus, $admin, $dryRun): void {
                $bus->execute(new OperationRequest(
                    'role.create',
                    ['name' => 'editor', 'label' => 'Duplicate Editor'],
                    new ExecutionContext($admin, 'c-dup-role-name-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
            });
        }

        $this->assertThrowsValidation($bus, 'role.create', [
            'name' => 'valid-name',
            'label' => '   ',
        ], $admin);

        // role.create and agent_token.create reject malformed permission/scope patterns
        $malformedPatterns = [
            'entity.*.read',
            'user..read',
            'user. read',
            '.*',
            'user.*.*',
            'entity.content.art*',
            '.user.read',
            'user.read.',
            "user.read\t",
        ];

        foreach ($malformedPatterns as $pattern) {
            try {
                $bus->execute(new OperationRequest(
                    'role.create',
                    ['name' => 'bad-perm-role', 'label' => 'Bad Perm Role', 'permissions' => ['user.read', 'user.read', $pattern]],
                    new ExecutionContext($admin, 'c-bad-role-perm'),
                ));
                self::fail(sprintf('Expected ValidationException for malformed role permission "%s".', $pattern));
            } catch (ValidationException $e) {
                self::assertArrayHasKey('/permissions/2', $e->validationResult()->errorsByPath());
            }

            try {
                $bus->execute(new OperationRequest(
                    'agent_token.create',
                    ['name' => 'bad-scope-bot', 'scopes' => ['user.read', 'user.read', $pattern]],
                    new ExecutionContext($admin, 'c-bad-token-scope'),
                ));
                self::fail(sprintf('Expected ValidationException for malformed token scope "%s".', $pattern));
            } catch (ValidationException $e) {
                self::assertArrayHasKey('/scopes/2', $e->validationResult()->errorsByPath());
            }
        }

        // agent_token.create invalid expires_at / duplicate id / empty scope entry
        $this->assertThrowsValidation($bus, 'agent_token.create', [
            'name' => 'bad-exp',
            'scopes' => ['user.read'],
            'expires_at' => 'not-a-datetime',
        ], $admin);

        $this->assertThrowsValidation($bus, 'agent_token.create', [
            'name' => 'bad-scope',
            'scopes' => ['   '],
        ], $admin);

        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'agent_token.create',
                ['id' => 't1', 'name' => 'dup-id', 'scopes' => ['user.read']],
                new ExecutionContext($admin, 'c-dup-token-id'),
            ));
        });

        // agent_token.revoke missing token
        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'agent_token.revoke',
                ['token_id' => 'missing-token'],
                new ExecutionContext($admin, 'c-missing-token'),
            ));
        });

        // Unknown additional property rejected by JSON Schema
        $this->assertThrowsValidation($bus, 'user.list', ['unknown' => 1], $admin);
        $this->assertThrowsValidation($bus, 'user.list', ['limit' => 201], $admin);
        $this->assertThrowsValidation($bus, 'user.list', ['limit' => -1], $admin);
        $this->assertThrowsValidation($bus, 'user.list', ['offset' => -1], $admin);
    }

    public function testGeneratedIdsPaginationExplicitNullsAndPasswordVerification(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $admin = new AuthenticatedActor('sys-admin', ActorType::Human, scopes: ['*']);

        // Generated role ID & default empty permissions
        $roleRes = $bus->execute(new OperationRequest(
            'role.create',
            ['name' => 'minimal', 'label' => 'Minimal', 'permissions' => ['user.read', 'user.read']],
            new ExecutionContext($admin, 'c-gen-role'),
        ));
        /** @var array{id: string, permissions: list<string>} $createdRole */
        $createdRole = $roleRes->data['role'];
        self::assertStringStartsWith('role_', $createdRole['id']);
        self::assertSame(['user.read'], $createdRole['permissions']);

        // Generated user ID, active: false, explicit password: null, deduplicated role_ids
        $u1Res = $bus->execute(new OperationRequest(
            'user.create',
            [
                'username' => 'inactive-user',
                'email' => 'inactive@example.com',
                'password' => null,
                'active' => false,
                'role_ids' => [$createdRole['id'], $createdRole['id']],
            ],
            new ExecutionContext($admin, 'c-gen-u1'),
        ));
        /** @var array{id: string, active: bool, role_ids: list<string>, created_at: string, updated_at: string} $u1 */
        $u1 = $u1Res->data['user'];
        self::assertStringStartsWith('usr_', $u1['id']);
        self::assertFalse($u1['active']);
        self::assertSame([$createdRole['id']], $u1['role_ids']);
        self::assertArrayHasKey('created_at', $u1);
        self::assertArrayHasKey('updated_at', $u1);
        self::assertArrayNotHasKey('roleIds', $u1);

        // Live user with password -> verifyPassword works via DatabaseUserRepository
        $u2Res = $bus->execute(new OperationRequest(
            'user.create',
            [
                'username' => 'pw-user',
                'email' => 'pw@example.com',
                'password' => 'my-strong-pass',
            ],
            new ExecutionContext($admin, 'c-gen-u2'),
        ));
        /** @var array{id: string} $u2 */
        $u2 = $u2Res->data['user'];
        $loadedU2 = $users->findById($u2['id']);
        self::assertNotNull($loadedU2);
        self::assertInstanceOf(DatabaseUserRepository::class, $users);
        self::assertTrue($users->verifyPassword($loadedU2, 'my-strong-pass'));
        self::assertFalse($users->verifyPassword($loadedU2, 'wrong-pass'));

        // Boundary pagination: limit: 0 and limit: 200, offset: 1
        self::assertSame(0, $bus->execute(new OperationRequest('user.list', ['limit' => 0], new ExecutionContext($admin, 'c-l0')))->data['count']);
        self::assertSame(1, $bus->execute(new OperationRequest('user.list', ['limit' => 1, 'offset' => 1], new ExecutionContext($admin, 'c-l1')))->data['count']);
        self::assertSame(2, $bus->execute(new OperationRequest('user.list', ['limit' => 200], new ExecutionContext($admin, 'c-l200')))->data['count']);

        // Generated token ID with explicit nulls and empty scopes
        $t1Res = $bus->execute(new OperationRequest(
            'agent_token.create',
            [
                'name' => 'empty-scopes-bot',
                'scopes' => [],
                'on_behalf_of' => null,
                'expires_at' => null,
            ],
            new ExecutionContext($admin, 'c-gen-t1'),
        ));
        /** @var array{id: string, token_prefix: string, on_behalf_of: string|null, expires_at: string|null, revoked_at: string|null, last_used_at: string|null, created_at: string, scopes: list<string>} $t1 */
        $t1 = $t1Res->data['token'];
        self::assertStringStartsWith('tok_', $t1['id']);
        self::assertArrayHasKey('token_prefix', $t1);
        self::assertNull($t1['on_behalf_of']);
        self::assertNull($t1['expires_at']);
        self::assertNull($t1['revoked_at']);
        self::assertNull($t1['last_used_at']);
        self::assertArrayHasKey('created_at', $t1);
        self::assertArrayNotHasKey('tokenPrefix', $t1);
        self::assertSame([], $t1['scopes']);

        // Token list pagination
        self::assertSame(0, $bus->execute(new OperationRequest('agent_token.list', ['limit' => 0, 'offset' => 0], new ExecutionContext($admin, 'c-tl0')))->data['count']);
        self::assertSame(1, $bus->execute(new OperationRequest('agent_token.list', ['limit' => 1, 'offset' => 0], new ExecutionContext($admin, 'c-tl1')))->data['count']);

        // Audit list with explicit nulls and verify full record shape + pagination metadata
        $auditRes = $bus->execute(new OperationRequest(
            'audit.list',
            [
                'limit' => 5,
                'offset' => 0,
                'actor_id' => null,
                'actor_type' => null,
                'operation' => null,
                'success' => null,
                'correlation_id' => null,
                'exclude_operations' => null,
            ],
            new ExecutionContext($admin, 'c-aud-nulls'),
        ));
        self::assertSame(4, $auditRes->data['count'] ?? null);
        self::assertSame(5, $auditRes->data['limit'] ?? null);
        self::assertSame(0, $auditRes->data['offset'] ?? null);
        self::assertIsInt($auditRes->data['total'] ?? null);
        self::assertSame(4, $auditRes->data['total']);
        /** @var list<array<string, mixed>> $records */
        $records = $auditRes->data['records'];
        self::assertArrayHasKey('occurred_at', $records[0]);
        self::assertArrayHasKey('correlation_id', $records[0]);
        self::assertArrayHasKey('metadata', $records[0]);
    }

    public function testAuditListSupportsServerSideFiltersOffsetPaginationAndTotal(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $audits = $this->getService($container, AuditRepositoryInterface::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $validator = new JsonSchemaValidator();

        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, scopes: ['*']);
        $agent = new AuthenticatedActor('tok-agent', ActorType::Agent, scopes: ['user.read', 'role.read'], onBehalfOf: 'usr-admin');

        // Seed mixed audit events (read-only operations are no longer audited by OperationBus by default
        // since phramecms/core 0.3.3, so read-event fixtures are seeded directly alongside the denied RBAC attempt)
        $audits->append(new AuditRecord(
            id: 'aud-read-1',
            occurredAt: $clock->now(),
            actorId: $admin->id(),
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: null,
            operation: 'user.list',
            target: null,
            dryRun: false,
            success: true,
            correlationId: 'corr-batch-1',
        ));
        $clock->setNow($clock->now()->modify('+1 second'));
        $audits->append(new AuditRecord(
            id: 'aud-read-2',
            occurredAt: $clock->now(),
            actorId: $admin->id(),
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: null,
            operation: 'role.list',
            target: null,
            dryRun: false,
            success: true,
            correlationId: 'corr-batch-1',
        ));
        $clock->setNow($clock->now()->modify('+1 second'));
        $audits->append(new AuditRecord(
            id: 'aud-read-3',
            occurredAt: $clock->now(),
            actorId: $agent->id(),
            actorType: ActorType::Agent,
            onBehalfOf: $agent->onBehalfOf(),
            sessionId: null,
            operation: 'user.list',
            target: null,
            dryRun: false,
            success: true,
            correlationId: 'corr-agent-1',
        ));
        $clock->setNow($clock->now()->modify('+1 second'));

        try {
            $bus->execute(new OperationRequest('role.create', ['name' => 'nope', 'label' => 'Nope'], new ExecutionContext($agent, 'corr-agent-denied')));
            self::fail('Expected AuthorizationException for unauthorized agent role.create.');
        } catch (AuthorizationException) {
            // Expected denied audit entry
        }

        $clock->setNow($clock->now()->modify('+1 second'));
        $audits->append(new AuditRecord(
            id: 'aud-sys-seed',
            occurredAt: $clock->now(),
            actorId: 'system',
            actorType: ActorType::System,
            onBehalfOf: null,
            sessionId: null,
            operation: 'config.get',
            target: 'app.name',
            dryRun: false,
            success: true,
            correlationId: 'corr-sys',
        ));

        // 1. Filter by actor_type = agent
        $agentRes = $bus->execute(new OperationRequest(
            'audit.list',
            ['actor_type' => 'agent'],
            new ExecutionContext($admin, 'corr-query-1'),
        ));
        self::assertTrue($validator->validate($agentRes->data, $registry->get('audit.list')->metadata()->outputSchema)->isValid());
        self::assertSame(2, $agentRes->data['total']);
        self::assertSame(2, $agentRes->data['count']);
        self::assertSame(0, $agentRes->data['offset']);
        /** @var list<array{actor_type: string, operation: string, success: bool}> $agentRecords */
        $agentRecords = $agentRes->data['records'];
        self::assertSame(['role.create', 'user.list'], array_column($agentRecords, 'operation'));

        // 2. Filter by success = false
        $deniedRes = $bus->execute(new OperationRequest(
            'audit.list',
            ['success' => false],
            new ExecutionContext($admin, 'corr-query-2'),
        ));
        self::assertSame(1, $deniedRes->data['total']);
        self::assertSame(1, $deniedRes->data['count']);
        /** @var list<array{operation: string, success: bool, correlation_id: string|null}> $deniedRecords */
        $deniedRecords = $deniedRes->data['records'];
        self::assertSame('role.create', $deniedRecords[0]['operation']);
        self::assertFalse($deniedRecords[0]['success']);
        self::assertSame('corr-agent-denied', $deniedRecords[0]['correlation_id']);

        // 3. Filter by correlation_id
        $corrRes = $bus->execute(new OperationRequest(
            'audit.list',
            ['correlation_id' => 'corr-batch-1'],
            new ExecutionContext($admin, 'corr-query-3'),
        ));
        self::assertSame(2, $corrRes->data['total']);
        /** @var list<array{operation: string}> $corrRecords */
        $corrRecords = $corrRes->data['records'];
        self::assertSame(['role.list', 'user.list'], array_column($corrRecords, 'operation'));

        // 4. Filter by exclude_operations + pagination (offset & total)
        $denoisedPage = $bus->execute(new OperationRequest(
            'audit.list',
            [
                'exclude_operations' => ['user.list', 'role.list', 'audit.list'],
                'limit' => 1,
                'offset' => 1,
            ],
            new ExecutionContext($admin, 'corr-query-4'),
        ));
        self::assertSame(2, $denoisedPage->data['total']);
        self::assertSame(1, $denoisedPage->data['count']);
        self::assertSame(1, $denoisedPage->data['limit']);
        self::assertSame(1, $denoisedPage->data['offset']);
        /** @var list<array{operation: string}> $denoisedRecords */
        $denoisedRecords = $denoisedPage->data['records'];
        self::assertSame('role.create', $denoisedRecords[0]['operation']);

        // 5. Count-only query with limit = 0 returns total without records
        $countOnly = $bus->execute(new OperationRequest(
            'audit.list',
            ['limit' => 0, 'actor_type' => 'system'],
            new ExecutionContext($admin, 'corr-query-5'),
        ));
        self::assertSame(1, $countOnly->data['total']);
        self::assertSame(0, $countOnly->data['count']);
        self::assertSame([], $countOnly->data['records']);

        // 6. Backward-compatible call using only {limit, actor_id, operation}
        $legacyRes = $bus->execute(new OperationRequest(
            'audit.list',
            ['limit' => 10, 'actor_id' => 'tok-agent', 'operation' => 'user.list'],
            new ExecutionContext($admin, 'corr-query-6'),
        ));
        self::assertSame(1, $legacyRes->data['total']);
        self::assertSame(1, $legacyRes->data['count']);
        self::assertSame(10, $legacyRes->data['limit']);
        self::assertSame(0, $legacyRes->data['offset']);
    }

    public function testSchemasTrimmingSortingDefaultClocksAndDirectValidation(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $tokens = $this->getService($container, AgentTokenRepositoryInterface::class);
        $tokenManager = $this->getService($container, TokenAuthenticatorInterface::class);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);

        $validator = new JsonSchemaValidator();
        $admin = new AuthenticatedActor('sys-admin', ActorType::Human, scopes: ['*']);
        $ctx = new ExecutionContext($admin, 'corr-schema');

        // Trimming + generated ID lengths + sorting of role_ids
        $roleZ = $bus->execute(new OperationRequest('role.create', [
            'id' => 'role-z',
            'name' => '  zeta-role  ',
            'label' => '  Zeta Role  ',
            'permissions' => ['user.read'],
        ], $ctx));
        self::assertTrue($validator->validate($roleZ->data, $registry->get('role.create')->metadata()->outputSchema)->isValid());
        /** @var array{name: string, label: string} $rz */
        $rz = $roleZ->data['role'];
        self::assertSame('zeta-role', $rz['name']);
        self::assertSame('Zeta Role', $rz['label']);

        $roleA = $bus->execute(new OperationRequest('role.create', [
            'id' => 'role-a',
            'name' => 'alpha-role',
            'label' => 'Alpha Role',
        ], $ctx));
        $genRoleRes = $bus->execute(new OperationRequest('role.create', [
            'name' => 'gen-role',
            'label' => 'Gen Role',
        ], $ctx));
        /** @var array{id: string} $genRole */
        $genRole = $genRoleRes->data['role'];
        self::assertSame(32 + 5, strlen($genRole['id']));
        self::assertTrue($validator->validate($roleA->data, $registry->get('role.create')->metadata()->outputSchema)->isValid());

        $userRes = $bus->execute(new OperationRequest('user.create', [
            'username' => '  trimmed-alice  ',
            'email' => '  trimmed@example.com  ',
            'role_ids' => ['role-z'],
        ], $ctx));
        self::assertTrue($validator->validate($userRes->data, $registry->get('user.create')->metadata()->outputSchema)->isValid());
        /** @var array{id: string, username: string, email: string} $trimmedUser */
        $trimmedUser = $userRes->data['user'];
        self::assertSame(36, strlen($trimmedUser['id']));
        self::assertSame('trimmed-alice', $trimmedUser['username']);
        self::assertSame('trimmed@example.com', $trimmedUser['email']);

        // user.assign_role sorts afterRoles lexicographically
        $assignRes = $bus->execute(new OperationRequest('user.assign_role', [
            'user_id' => $trimmedUser['id'],
            'role_id' => 'role-a',
        ], $ctx));
        self::assertTrue($validator->validate($assignRes->data, $registry->get('user.assign_role')->metadata()->outputSchema)->isValid());
        self::assertSame(['role-a', 'role-z'], $assignRes->data['role_ids'] ?? null);

        // agent_token.create + trim + outputSchema
        $tokRes = $bus->execute(new OperationRequest('agent_token.create', [
            'name' => '  trimmed-bot  ',
            'scopes' => ['user.read'],
        ], $ctx));
        self::assertTrue($validator->validate($tokRes->data, $registry->get('agent_token.create')->metadata()->outputSchema)->isValid());
        /** @var array{id: string, name: string} $tokData */
        $tokData = $tokRes->data['token'];
        self::assertSame('trimmed-bot', $tokData['name']);

        // List & revoke outputSchema validation
        foreach ([
            ['user.list', []],
            ['role.list', []],
            ['agent_token.list', []],
            ['audit.list', []],
            ['agent_token.revoke', ['token_id' => $tokData['id']]],
        ] as [$opName, $opInput]) {
            $res = $bus->execute(new OperationRequest($opName, $opInput, $ctx));
            self::assertTrue(
                $validator->validate($res->data, $registry->get($opName)->metadata()->outputSchema)->isValid(),
                sprintf('Output schema validation failed for "%s".', $opName),
            );
        }

        // Input schema boundaries: empty string rejected, maxLength 64/191 accepted & 65/192 rejected, missing required, additionalProperties
        $id64 = str_repeat('a', 64);
        $id65 = str_repeat('a', 65);
        $name191 = str_repeat('b', 191);
        $name192 = str_repeat('b', 192);

        self::assertTrue($validator->validate(['id' => $id64, 'name' => $name191, 'label' => $name191], $registry->get('role.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['id' => $id65, 'name' => 'ok', 'label' => 'ok'], $registry->get('role.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => $name192, 'label' => 'ok'], $registry->get('role.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => '', 'label' => 'ok'], $registry->get('role.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => 'ok'], $registry->get('role.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => 'ok', 'label' => 'ok', 'extra' => 1], $registry->get('role.create')->metadata()->inputSchema)->isValid());

        self::assertFalse($validator->validate(['name' => 'ok', 'scopes' => ['user.read'], 'on_behalf_of' => $id65], $registry->get('agent_token.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => 'ok'], $registry->get('agent_token.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['name' => 'ok', 'scopes' => ['user.read'], 'extra' => 1], $registry->get('agent_token.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate([], $registry->get('agent_token.revoke')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['token_id' => $id65], $registry->get('agent_token.revoke')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['token_id' => 't', 'extra' => 1], $registry->get('agent_token.revoke')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['user_id' => 'u'], $registry->get('user.assign_role')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['user_id' => 'u', 'role_id' => 'r', 'extra' => 1], $registry->get('user.assign_role')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['username' => 'u'], $registry->get('user.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['username' => 'u', 'email' => 'u@e.com', 'password' => 'short7!'], $registry->get('user.create')->metadata()->inputSchema)->isValid());
        self::assertTrue($validator->validate(['username' => 'u', 'email' => 'u@e.com', 'password' => 'exact8!!'], $registry->get('user.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['username' => 'u', 'email' => 'u@e.com', 'extra' => 1], $registry->get('user.create')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['limit' => '10'], $registry->get('user.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['actor_id' => ''], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['actor_id' => $name192], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['actor_type' => 'robot'], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertTrue($validator->validate(['actor_type' => null], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertTrue($validator->validate(['actor_type' => 'agent', 'success' => false, 'offset' => 10, 'correlation_id' => 'c1', 'exclude_operations' => ['config.get']], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['success' => 'true'], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['offset' => -1], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['correlation_id' => ''], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['exclude_operations' => ['']], $registry->get('audit.list')->metadata()->inputSchema)->isValid());
        self::assertFalse($validator->validate(['extra' => 1], $registry->get('audit.list')->metadata()->inputSchema)->isValid());

        // Direct OperationSupport & operation execute() validation edge cases + default SystemClock fallback
        $defaultUserCreate = new UserCreateOperation($users, $roles);
        $defaultTokenCreate = new AgentTokenCreateOperation($tokenManager, $tokens, $roles, $users);
        $defaultTokenRevoke = new AgentTokenRevokeOperation($tokenManager, $tokens);
        $roleCreate = new RoleCreateOperation($roles, $users);
        $userList = new UserListOperation($users);
        $roleList = new RoleListOperation($roles);
        $tokenList = new AgentTokenListOperation($tokens);
        $auditList = new AuditListOperation($this->getService($container, AuditRepositoryInterface::class));
        $assignRole = new UserAssignRoleOperation($users, $roles);

        self::assertSame(
            ['a', 'b'],
            OperationSupport::extractStringList(['items' => ['a', 'a', 'b']], 'items', required: true),
        );
        self::assertTrue(array_is_list(OperationSupport::extractStringList(['items' => ['a', 'a', 'b']], 'items')));

        $directInvalidCalls = [
            ['/limit', static fn(): mixed => $userList->execute(['limit' => '10'], $ctx)],
            ['/limit', static fn(): mixed => $roleList->execute(['limit' => -1], $ctx)],
            ['/limit', static fn(): mixed => $tokenList->execute(['limit' => 201], $ctx)],
            ['/offset', static fn(): mixed => $auditList->execute(['offset' => '0'], $ctx)],
            ['/actor_type', static fn(): mixed => $auditList->execute(['actor_type' => 123], $ctx)],
            ['/actor_type', static fn(): mixed => $auditList->execute(['actor_type' => 'robot'], $ctx)],
            ['/success', static fn(): mixed => $auditList->execute(['success' => 'yes'], $ctx)],
            ['/correlation_id', static fn(): mixed => $auditList->execute(['correlation_id' => '   '], $ctx)],
            ['/exclude_operations', static fn(): mixed => $auditList->execute(['exclude_operations' => 'config.get'], $ctx)],
            ['/exclude_operations/0', static fn(): mixed => $auditList->execute(['exclude_operations' => ['  ']], $ctx)],
            ['/offset', static fn(): mixed => $userList->execute(['offset' => -1], $ctx)],
            ['/username', static fn(): mixed => $defaultUserCreate->execute(['username' => 123, 'email' => 'a@b.com'], $ctx)],
            ['/active', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'active' => 'yes'], $ctx)],
            ['/id', static fn(): mixed => $defaultUserCreate->execute(['id' => '   ', 'username' => 'u2', 'email' => 'u2@b.com'], $ctx)],
            ['/role_ids', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'role_ids' => ['a' => 'b']], $ctx)],
            ['/role_ids/0', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'role_ids' => ['  ']], $ctx)],
            ['/password', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'password' => ''], $ctx)],
            ['/password', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'password' => 'short7!'], $ctx)],
            ['/password', static fn(): mixed => $defaultUserCreate->execute(['username' => 'u2', 'email' => 'u2@b.com', 'password' => 123], $ctx)],
            ['/scopes', static fn(): mixed => $defaultTokenCreate->execute(['name' => 'bot'], $ctx)],
            ['/user_id', static fn(): mixed => $assignRole->execute(['user_id' => '', 'role_id' => 'r'], $ctx)],
            ['/name', static fn(): mixed => $roleCreate->execute(['name' => 1, 'label' => 'L'], $ctx)],
        ];

        foreach ($directInvalidCalls as [$expectedPath, $call]) {
            try {
                $call();
                self::fail(sprintf('Expected ValidationException at "%s".', $expectedPath));
            } catch (ValidationException $e) {
                self::assertArrayHasKey($expectedPath, $e->validationResult()->errorsByPath());
            }
        }

        // Exercise default SystemClock instances directly
        $defaultCreatedTok = $defaultTokenCreate->execute(['name' => 'sysclock-bot', 'scopes' => ['user.read']], $ctx);
        self::assertTrue($defaultCreatedTok->data['issued'] ?? false);
        /** @var array{id: string} $sysTok */
        $sysTok = $defaultCreatedTok->data['token'];
        $defaultRevokedTok = $defaultTokenRevoke->execute(['token_id' => $sysTok['id']], $ctx);
        self::assertTrue($defaultRevokedTok->data['revoked'] ?? false);
    }

    public function testFullKernelOperationBusIntegrationOnSqliteWhenAvailable(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('ext-pdo_sqlite is not loaded in this PHP environment.');
        }

        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(DbalConnection::fromDsn('sqlite::memory:'), $clock);
        $bus = $this->getService($kernel->container(), OperationBus::class);
        $audits = $this->getService($kernel->container(), AuditRepositoryInterface::class);

        $admin = new AuthenticatedActor('sqlite-admin', ActorType::Human, scopes: ['*']);

        $created = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'sqlite-bot', 'scopes' => ['user.read']],
            new ExecutionContext($admin, 'corr-sqlite-token'),
        ));

        self::assertTrue($created->data['issued'] ?? false);
        $plaintext = $created->data['plaintext_token'] ?? null;
        self::assertIsString($plaintext);

        $records = $audits->recent();
        self::assertCount(1, $records);
        self::assertStringNotContainsString($plaintext, json_encode($records[0]->metadata, JSON_THROW_ON_ERROR));
    }

    public function testUserCreateWithRoleIdsRequiresUserAdminPermission(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-writer', 'writer', 'User Writer', ['user.write']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.write', 'user.admin']));
        $roles->save(new Role('role-viewer', 'viewer', 'Viewer', ['entity.read']));

        $users->save(new User('usr-super', 'super', 'super@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-writer', 'writer', 'writer@example.com', true, ['role-writer'], $now, $now));
        $users->save(new User('usr-uadmin', 'uadmin', 'uadmin@example.com', true, ['role-uadmin'], $now, $now));

        $humanWriter = new AuthenticatedActor('usr-writer', ActorType::Human, roleIds: ['role-writer']);
        $agentWriter = new AuthenticatedActor('tok-writer', ActorType::Agent, scopes: ['user.write'], onBehalfOf: 'usr-super');
        $humanUadmin = new AuthenticatedActor('usr-uadmin', ActorType::Human, roleIds: ['role-uadmin']);
        $superAdmin = new AuthenticatedActor('usr-super', ActorType::Human, roleIds: ['role-super']);

        // 1. user.write-only human and agent CANNOT pass non-empty role_ids (live or dryRun, existing or unknown role)
        foreach ([$humanWriter, $agentWriter] as $writer) {
            foreach ([false, true] as $dryRun) {
                foreach ([['role-super'], ['role-viewer'], ['role-nonexistent']] as $roleIds) {
                    try {
                        $bus->execute(new OperationRequest(
                            operation: 'user.create',
                            input: [
                                'username' => 'escalated_' . bin2hex(random_bytes(4)),
                                'email' => bin2hex(random_bytes(4)) . '@example.com',
                                'password' => 'EscalatePass123!',
                                'role_ids' => $roleIds,
                            ],
                            context: new ExecutionContext($writer, 'corr-create-role-deny', dryRun: $dryRun),
                        ));
                        self::fail('Expected AuthorizationException when user.write-only actor creates user with role_ids.');
                    } catch (AuthorizationException $e) {
                        self::assertSame(['user.admin'], $e->requiredPermissions());
                    }
                }
            }
        }

        // 2. user.write-only actor CAN create a user with no role_ids (omitted or empty [])
        $noRolesDry = $bus->execute(new OperationRequest(
            operation: 'user.create',
            input: ['username' => 'plain_dry', 'email' => 'plain_dry@example.com', 'role_ids' => []],
            context: new ExecutionContext($agentWriter, 'corr-plain-dry', dryRun: true),
        ));
        self::assertTrue($noRolesDry->dryRun);
        self::assertFalse($noRolesDry->data['created']);

        $noRolesLive = $bus->execute(new OperationRequest(
            operation: 'user.create',
            input: ['username' => 'plain_live', 'email' => 'plain_live@example.com'],
            context: new ExecutionContext($humanWriter, 'corr-plain-live'),
        ));
        self::assertTrue($noRolesLive->data['created']);

        // 3. Authorized user.admin (assigning a role within its own permissions) and * actors succeed under dryRun: true and false
        foreach ([[$humanUadmin, 'role-writer'], [$superAdmin, 'role-viewer']] as $index => [$authorizedActor, $assignableRoleId]) {
            $dry = $bus->execute(new OperationRequest(
                operation: 'user.create',
                input: [
                    'username' => 'auth_dry_' . $index,
                    'email' => sprintf('auth_dry_%d@example.com', $index),
                    'role_ids' => [$assignableRoleId],
                ],
                context: new ExecutionContext($authorizedActor, 'corr-auth-dry-' . $index, dryRun: true),
            ));
            self::assertTrue($dry->dryRun);
            self::assertFalse($dry->data['created']);

            $live = $bus->execute(new OperationRequest(
                operation: 'user.create',
                input: [
                    'username' => 'auth_live_' . $index,
                    'email' => sprintf('auth_live_%d@example.com', $index),
                    'role_ids' => [$assignableRoleId],
                ],
                context: new ExecutionContext($authorizedActor, 'corr-auth-live-' . $index),
            ));
            self::assertTrue($live->data['created']);
        }

        // 3b. user.admin-only actor CANNOT create a user with a role granting '*' or unowned permissions (strict subset attenuation)
        foreach (['role-super', 'role-viewer'] as $unownedRoleId) {
            foreach ([false, true] as $dryRun) {
                try {
                    $bus->execute(new OperationRequest(
                        operation: 'user.create',
                        input: [
                            'username' => 'attenuated_' . bin2hex(random_bytes(4)),
                            'email' => bin2hex(random_bytes(4)) . '@example.com',
                            'role_ids' => [$unownedRoleId],
                        ],
                        context: new ExecutionContext($humanUadmin, 'corr-uadmin-attenuate-deny', dryRun: $dryRun),
                    ));
                    self::fail(sprintf('Expected AuthorizationException when user.admin assigns unowned role "%s" via user.create.', $unownedRoleId));
                } catch (AuthorizationException $e) {
                    self::assertSame(['user.admin'], $e->requiredPermissions());
                    self::assertStringNotContainsString('entity.read', $e->getMessage());
                }
            }
        }

        // 4. Trusted System actor succeeds on direct execution
        $directCreate = new UserCreateOperation($users, $roles, $clock);
        $sysRes = $directCreate->execute(
            ['username' => 'sys_created', 'email' => 'sys_created@example.com', 'role_ids' => ['role-super']],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'corr-sys-create'),
        );
        self::assertTrue($sysRes->data['created']);
    }

    public function testPermissionAttenuationInAgentTokenCreateRoleCreateAndUserAssignRole(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $tokens = $this->getService($container, AgentTokenRepositoryInterface::class);
        $tokenManager = $this->getService($container, TokenAuthenticatorInterface::class);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-bot-mgr', 'bot_mgr', 'Bot Manager', ['agent_token.write', 'entity.content.*']));
        $roles->save(new Role('role-radmin', 'radmin', 'Role Admin', ['role.admin']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.admin']));
        $roles->save(new Role('role-viewer', 'viewer', 'Viewer', ['entity.read']));
        $roles->save(new Role('role-empty', 'empty', 'Empty', []));

        $users->save(new User('usr-super', 'super', 'super@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-bot-mgr', 'bot_mgr', 'bm@example.com', true, ['role-bot-mgr'], $now, $now));
        $users->save(new User('usr-radmin', 'radmin', 'ra@example.com', true, ['role-radmin'], $now, $now));
        $users->save(new User('usr-uadmin', 'uadmin', 'ua@example.com', true, ['role-uadmin'], $now, $now));
        $users->save(new User('usr-target', 'target', 'target@example.com', true, [], $now, $now));

        $tokenWriterAgent = new AuthenticatedActor('tok-tw', ActorType::Agent, scopes: ['agent_token.write'], onBehalfOf: 'usr-super');
        $scopedTokenAgent = new AuthenticatedActor('tok-tw-ent', ActorType::Agent, scopes: ['agent_token.write', 'entity.*']);
        $humanBotMgr = new AuthenticatedActor('usr-bot-mgr', ActorType::Human, roleIds: ['role-bot-mgr']);
        $humanRadmin = new AuthenticatedActor('usr-radmin', ActorType::Human, roleIds: ['role-radmin']);
        $humanUadmin = new AuthenticatedActor('usr-uadmin', ActorType::Human, roleIds: ['role-uadmin']);
        $agentUadmin = new AuthenticatedActor('tok-uadmin', ActorType::Agent, scopes: ['user.admin'], onBehalfOf: 'usr-super');
        $superAdmin = new AuthenticatedActor('usr-super', ActorType::Human, roleIds: ['role-super']);

        // 1. agent_token.create attenuation
        foreach ([['*'], ['entity.read'], ['agent_token.write', '*']] as $forbiddenScopes) {
            foreach ([false, true] as $dryRun) {
                $this->assertThrows(AuthorizationException::class, static function () use ($bus, $tokenWriterAgent, $forbiddenScopes, $dryRun): void {
                    $bus->execute(new OperationRequest(
                        'agent_token.create',
                        ['name' => 'escalated-bot', 'scopes' => $forbiddenScopes],
                        new ExecutionContext($tokenWriterAgent, 'c-tok-attenuate-deny', dryRun: $dryRun),
                    ));
                });
            }
        }

        // Human bot manager with entity.content.* cannot mint broader entity.* or *
        foreach ([['entity.*'], ['*']] as $tooBroad) {
            $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanBotMgr, $tooBroad): void {
                $bus->execute(new OperationRequest(
                    'agent_token.create',
                    ['name' => 'broad-bot', 'scopes' => $tooBroad],
                    new ExecutionContext($humanBotMgr, 'c-tok-human-deny'),
                ));
            });
        }

        // Scoped agent & human CAN mint subset scopes and empty scopes
        $subToken = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'narrow-bot', 'scopes' => ['entity.content.*', 'entity.content.article.read']],
            new ExecutionContext($scopedTokenAgent, 'c-tok-subset-ok'),
        ));
        self::assertTrue($subToken->data['issued']);

        $emptyScopeToken = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'probe-bot', 'scopes' => []],
            new ExecutionContext($tokenWriterAgent, 'c-tok-empty-ok'),
        ));
        self::assertTrue($emptyScopeToken->data['issued']);

        $humanSubToken = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'human-sub-bot', 'scopes' => ['entity.content.article.read']],
            new ExecutionContext($humanBotMgr, 'c-tok-human-ok'),
        ));
        self::assertTrue($humanSubToken->data['issued']);

        // Super-admin (*) and trusted System can mint '*'
        $superToken = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'super-bot', 'scopes' => ['*']],
            new ExecutionContext($superAdmin, 'c-tok-super-ok'),
        ));
        self::assertTrue($superToken->data['issued']);

        $directTokenCreate = new AgentTokenCreateOperation($tokenManager, $tokens, $roles, $users, $clock);
        $sysToken = $directTokenCreate->execute(
            ['name' => 'sys-bot', 'scopes' => ['*']],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'c-tok-sys-ok'),
        );
        self::assertTrue($sysToken->data['issued']);

        // 2. role.create attenuation
        foreach ([['*'], ['entity.write'], ['role.admin', 'user.admin']] as $forbiddenPerms) {
            foreach ([false, true] as $dryRun) {
                $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanRadmin, $forbiddenPerms, $dryRun): void {
                    $bus->execute(new OperationRequest(
                        'role.create',
                        ['name' => 'rogue_role', 'label' => 'Rogue', 'permissions' => $forbiddenPerms],
                        new ExecutionContext($humanRadmin, 'c-rcreate-deny', dryRun: $dryRun),
                    ));
                });
            }
        }

        // role.admin-only CAN create role with [] or ['role.admin']
        $allowedRole = $bus->execute(new OperationRequest(
            'role.create',
            ['name' => 'delegated_radmin', 'label' => 'Delegated Role Admin', 'permissions' => ['role.admin']],
            new ExecutionContext($humanRadmin, 'c-rcreate-ok'),
        ));
        self::assertTrue($allowedRole->data['created']);

        // Trusted System can create role with ['*']
        $directRoleCreate = new RoleCreateOperation($roles, $users);
        $sysRole = $directRoleCreate->execute(
            ['name' => 'sys_super', 'label' => 'Sys Super', 'permissions' => ['*']],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'c-rcreate-sys'),
        );
        self::assertTrue($sysRole->data['created']);

        // 3. user.assign_role attenuation
        foreach ([$humanUadmin, $agentUadmin] as $uadmin) {
            foreach (['role-super', 'role-viewer'] as $forbiddenRoleId) {
                foreach ([false, true] as $dryRun) {
                    try {
                        $bus->execute(new OperationRequest(
                            'user.assign_role',
                            ['user_id' => 'usr-target', 'role_id' => $forbiddenRoleId],
                            new ExecutionContext($uadmin, 'c-assign-deny', dryRun: $dryRun),
                        ));
                        self::fail(sprintf('Expected AuthorizationException when user.admin assigns "%s".', $forbiddenRoleId));
                    } catch (AuthorizationException $e) {
                        self::assertSame(['user.admin'], $e->requiredPermissions());
                        self::assertStringNotContainsString('entity.read', $e->getMessage());
                        self::assertStringNotContainsString('*', $e->getMessage());
                    }
                }
            }
        }

        // user.admin CAN assign empty role or role with only user.admin
        $assignEmpty = $bus->execute(new OperationRequest(
            'user.assign_role',
            ['user_id' => 'usr-target', 'role_id' => 'role-empty'],
            new ExecutionContext($humanUadmin, 'c-assign-empty-ok'),
        ));
        self::assertTrue($assignEmpty->data['assigned']);

        $assignOwned = $bus->execute(new OperationRequest(
            'user.assign_role',
            ['user_id' => 'usr-target', 'role_id' => 'role-uadmin'],
            new ExecutionContext($humanUadmin, 'c-assign-owned-ok'),
        ));
        self::assertTrue($assignOwned->data['assigned']);

        // Super-admin (*) and trusted System CAN assign role-super
        $assignSuper = $bus->execute(new OperationRequest(
            'user.assign_role',
            ['user_id' => 'usr-target', 'role_id' => 'role-super'],
            new ExecutionContext($superAdmin, 'c-assign-super-ok'),
        ));
        self::assertTrue($assignSuper->data['assigned']);

        $directAssign = new UserAssignRoleOperation($users, $roles);
        $sysAssign = $directAssign->execute(
            ['user_id' => 'usr-uadmin', 'role_id' => 'role-super'],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'c-assign-sys-ok'),
        );
        self::assertTrue($sysAssign->data['assigned']);
    }

    public function testAnonymousRoleCannotBeAssignedViaUserAssignRoleOrUserCreate(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-14T08:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role('role-writer', 'writer', 'Writer', ['user.write']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.read']));
        $roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: [],
        ));

        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $users->save(new User('usr-writer', 'writer', 'writer@example.com', true, ['role-writer'], $now, $now));
        $users->save(new User('usr-alice', 'alice', 'alice@example.com', true, [], $now, $now));

        $adminActor = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);
        $writerActor = new AuthenticatedActor('usr-writer', ActorType::Human, roleIds: ['role-writer']);
        $systemActor = new AuthenticatedActor('system', ActorType::System);

        $directAssign = new UserAssignRoleOperation($users, $roles);
        $directCreate = new UserCreateOperation($users, $roles, $clock);

        // 1. user.assign_role rejects role_anonymous on both live and dry-run calls (OperationBus and direct System)
        foreach ([false, true] as $dryRun) {
            try {
                $bus->execute(new OperationRequest(
                    operation: 'user.assign_role',
                    input: [
                        'user_id' => 'usr-alice',
                        'role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID,
                    ],
                    context: new ExecutionContext($adminActor, 'c-assign-anon-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
                self::fail('Expected ValidationException when assigning role_anonymous via user.assign_role.');
            } catch (ValidationException $e) {
                $errors = $e->validationResult()->errors;
                self::assertCount(1, $errors);
                self::assertSame('/role_id', $errors[0]->path);
                self::assertSame('protected', $errors[0]->keyword);
                self::assertStringContainsString(AuthenticatedActor::ANONYMOUS_ROLE_ID, $errors[0]->message);
                self::assertStringContainsString('anonymous', $errors[0]->message);
            }

            try {
                $directAssign->execute(
                    [
                        'user_id' => 'usr-alice',
                        'role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID,
                    ],
                    new ExecutionContext($systemActor, 'c-assign-anon-sys-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                );
                self::fail('Expected ValidationException when System assigns role_anonymous via user.assign_role.');
            } catch (ValidationException $e) {
                self::assertArrayHasKey('/role_id', $e->validationResult()->errorsByPath());
            }
        }
        self::assertSame([], $users->findById('usr-alice')?->roleIds);

        // 2. user.create rejects role_ids containing role_anonymous (solo or mixed) on both live and dry-run calls
        $roleIdCases = [
            ['/role_ids/0', [AuthenticatedActor::ANONYMOUS_ROLE_ID]],
            ['/role_ids/1', ['role-editor', AuthenticatedActor::ANONYMOUS_ROLE_ID]],
        ];

        foreach ($roleIdCases as [$expectedPath, $roleIds]) {
            foreach ([false, true] as $dryRun) {
                $username = 'bob_' . ($dryRun ? 'dry' : 'live') . '_' . count($roleIds);
                $email = $username . '@example.com';

                try {
                    $bus->execute(new OperationRequest(
                        operation: 'user.create',
                        input: [
                            'username' => $username,
                            'email' => $email,
                            'role_ids' => $roleIds,
                        ],
                        context: new ExecutionContext($adminActor, 'c-create-anon-' . $username, dryRun: $dryRun),
                    ));
                    self::fail('Expected ValidationException when creating user with role_anonymous.');
                } catch (ValidationException $e) {
                    $errors = $e->validationResult()->errors;
                    self::assertCount(1, $errors);
                    self::assertSame($expectedPath, $errors[0]->path);
                    self::assertSame('protected', $errors[0]->keyword);
                    self::assertStringContainsString(AuthenticatedActor::ANONYMOUS_ROLE_ID, $errors[0]->message);
                    self::assertStringContainsString('anonymous', $errors[0]->message);
                }

                self::assertNull($users->findByUsername($username));

                try {
                    $directCreate->execute(
                        [
                            'username' => 'sys_' . $username,
                            'email' => 'sys_' . $email,
                            'role_ids' => $roleIds,
                        ],
                        new ExecutionContext($systemActor, 'c-create-anon-sys-' . $username, dryRun: $dryRun),
                    );
                    self::fail('Expected ValidationException when System creates user with role_anonymous.');
                } catch (ValidationException $e) {
                    self::assertArrayHasKey($expectedPath, $e->validationResult()->errorsByPath());
                }

                self::assertNull($users->findByUsername('sys_' . $username));
            }
        }

        // 3. user.write-only actor lacking user.admin still gets AuthorizationException when passing role_anonymous
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $writerActor): void {
            $bus->execute(new OperationRequest(
                operation: 'user.create',
                input: [
                    'username' => 'unauth_anon',
                    'email' => 'unauth_anon@example.com',
                    'role_ids' => [AuthenticatedActor::ANONYMOUS_ROLE_ID],
                ],
                context: new ExecutionContext($writerActor, 'c-create-anon-unauth'),
            ));
        });
    }

    public function testAllOperationOutputSchemasAndModelPayloadsUseSnakeCaseKeys(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);

        $roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $now = $clock->now();
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        foreach ($registry->all() as $operation) {
            $schema = $operation->metadata()->outputSchema;
            $this->assertSchemaPropertyNamesAreSnakeCase($schema, $operation->metadata()->name);
        }

        $userCreate = $bus->execute(new OperationRequest(
            'user.create',
            ['username' => 'snake-user', 'email' => 'snake@example.com'],
            new ExecutionContext($admin, 'c-snake-u-create'),
        ));
        $this->assertArrayKeysAreSnakeCase($userCreate->data, 'user.create');

        /** @var array{id: string} $createdUser */
        $createdUser = $userCreate->data['user'];

        $userList = $bus->execute(new OperationRequest('user.list', [], new ExecutionContext($admin, 'c-snake-u-list')));
        $this->assertArrayKeysAreSnakeCase($userList->data, 'user.list');

        $userUpdate = $bus->execute(new OperationRequest(
            'user.update',
            ['user_id' => $createdUser['id'], 'email' => 'snake2@example.com'],
            new ExecutionContext($admin, 'c-snake-u-update'),
        ));
        $this->assertArrayKeysAreSnakeCase($userUpdate->data, 'user.update');

        $tokenCreate = $bus->execute(new OperationRequest(
            'agent_token.create',
            ['name' => 'snake-bot', 'scopes' => ['user.read']],
            new ExecutionContext($admin, 'c-snake-t-create'),
        ));
        $this->assertArrayKeysAreSnakeCase($tokenCreate->data, 'agent_token.create');

        /** @var array{id: string} $createdToken */
        $createdToken = $tokenCreate->data['token'];

        $tokenList = $bus->execute(new OperationRequest('agent_token.list', [], new ExecutionContext($admin, 'c-snake-t-list')));
        $this->assertArrayKeysAreSnakeCase($tokenList->data, 'agent_token.list');

        $tokenRevoke = $bus->execute(new OperationRequest(
            'agent_token.revoke',
            ['token_id' => $createdToken['id']],
            new ExecutionContext($admin, 'c-snake-t-revoke'),
        ));
        $this->assertArrayKeysAreSnakeCase($tokenRevoke->data, 'agent_token.revoke');
    }

    /**
     * @param array<string, mixed> $schema
     */
    private function assertSchemaPropertyNamesAreSnakeCase(array $schema, string $context): void
    {
        if (isset($schema['required']) && is_array($schema['required'])) {
            foreach ($schema['required'] as $field) {
                self::assertIsString($field);
                self::assertMatchesRegularExpression('/^[a-z][a-z0-9_]*$/', $field, sprintf('%s outputSchema required key "%s" must be snake_case.', $context, $field));
            }
        }

        if (isset($schema['properties']) && is_array($schema['properties'])) {
            foreach ($schema['properties'] as $name => $subSchema) {
                self::assertIsString($name);
                self::assertMatchesRegularExpression('/^[a-z][a-z0-9_]*$/', $name, sprintf('%s outputSchema property "%s" must be snake_case.', $context, $name));
                if (is_array($subSchema)) {
                    /** @var array<string, mixed> $nested */
                    $nested = $subSchema;
                    $this->assertSchemaPropertyNamesAreSnakeCase($nested, $context . '.' . $name);
                }
            }
        }

        if (isset($schema['items']) && is_array($schema['items'])) {
            /** @var array<string, mixed> $items */
            $items = $schema['items'];
            $this->assertSchemaPropertyNamesAreSnakeCase($items, $context . '[]');
        }
    }

    /**
     * @param array<array-key, mixed> $payload
     */
    private function assertArrayKeysAreSnakeCase(array $payload, string $context): void
    {
        foreach ($payload as $key => $value) {
            if (is_string($key)) {
                self::assertMatchesRegularExpression('/^[a-z][a-z0-9_]*$/', $key, sprintf('%s payload key "%s" must be snake_case.', $context, $key));
            }
            if (is_array($value)) {
                $this->assertArrayKeysAreSnakeCase($value, $context . '.' . (string) $key);
            }
        }
    }

    public function testCredentialBearingOperationsOptOutOfIdempotencyReplayAndProposals(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-14T09:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $registry = $this->getService($container, OperationRegistry::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);

        $optedOutOperations = [
            AgentTokenCreateOperation::NAME,
            UserCreateOperation::NAME,
            UserSetPasswordOperation::NAME,
        ];

        foreach ($registry->all() as $operation) {
            $metadata = $operation->metadata();
            $expected = !in_array($metadata->name, $optedOutOperations, true);
            self::assertSame(
                $expected,
                $metadata->supportsIdempotencyReplay,
                sprintf('Unexpected supportsIdempotencyReplay flag for operation "%s".', $metadata->name),
            );
            self::assertSame(
                $expected,
                $metadata->supportsProposals,
                sprintf('Unexpected supportsProposals flag for operation "%s".', $metadata->name),
            );
        }

        $spyStore = new class implements IdempotencyStoreInterface {
            /** @var list<array{actorId: string, operation: string, key: string, inputHash: ?string}> */
            private array $gets = [];

            /** @var list<array{actorId: string, operation: string, key: string, result: OperationResult, inputHash: ?string}> */
            private array $puts = [];

            /**
             * @return list<array{actorId: string, operation: string, key: string, inputHash: ?string}>
             */
            public function gets(): array
            {
                return $this->gets;
            }

            /**
             * @return list<array{actorId: string, operation: string, key: string, result: OperationResult, inputHash: ?string}>
             */
            public function puts(): array
            {
                return $this->puts;
            }

            public function get(string $actorId, string $operation, string $key, ?string $inputHash = null): ?OperationResult
            {
                $this->gets[] = [
                    'actorId' => $actorId,
                    'operation' => $operation,
                    'key' => $key,
                    'inputHash' => $inputHash,
                ];

                return null;
            }

            public function put(
                string $actorId,
                string $operation,
                string $key,
                OperationResult $result,
                ?string $inputHash = null,
            ): void {
                $this->puts[] = [
                    'actorId' => $actorId,
                    'operation' => $operation,
                    'key' => $key,
                    'result' => $result,
                    'inputHash' => $inputHash,
                ];
            }
        };

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $this->getService($container, PolicyEnforcerInterface::class),
            schemaValidator: $this->getService($container, SchemaValidatorInterface::class),
            auditLogger: $this->getService($container, AuditLoggerInterface::class),
            idempotencyStore: $spyStore,
            clock: $clock,
        );

        $roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $now = $clock->now();
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        // 1. agent_token.create with idempotencyKey must NEVER touch IdempotencyStoreInterface
        $tokenResult1 = $bus->execute(new OperationRequest(
            operation: AgentTokenCreateOperation::NAME,
            input: ['name' => 'bot-one', 'scopes' => ['user.read']],
            context: new ExecutionContext($admin, 'corr-idem-tok-1', idempotencyKey: 'idem-tok-key'),
        ));
        self::assertIsString($tokenResult1->data['plaintext_token'] ?? null);
        self::assertSame([], $spyStore->gets());
        self::assertSame([], $spyStore->puts());

        // Repeating with the same idempotencyKey issues a fresh token rather than replaying a cached secret
        $tokenResult2 = $bus->execute(new OperationRequest(
            operation: AgentTokenCreateOperation::NAME,
            input: ['name' => 'bot-one', 'scopes' => ['user.read']],
            context: new ExecutionContext($admin, 'corr-idem-tok-2', idempotencyKey: 'idem-tok-key'),
        ));
        self::assertIsString($tokenResult2->data['plaintext_token'] ?? null);
        self::assertNotSame($tokenResult1->data['plaintext_token'], $tokenResult2->data['plaintext_token']);
        self::assertSame([], $spyStore->gets());
        self::assertSame([], $spyStore->puts());

        // 2. user.create with password + idempotencyKey must NEVER touch IdempotencyStoreInterface
        $createResult = $bus->execute(new OperationRequest(
            operation: UserCreateOperation::NAME,
            input: [
                'username' => 'secret-user',
                'email' => 'secret@example.com',
                'password' => 'SuperSecretPassword!2026',
            ],
            context: new ExecutionContext($admin, 'corr-idem-usr-1', idempotencyKey: 'idem-usr-create-key'),
        ));
        /** @var array{id: string} $createdUser */
        $createdUser = $createResult->data['user'];
        self::assertSame([], $spyStore->gets());
        self::assertSame([], $spyStore->puts());

        // 3. user.set_password with idempotencyKey must NEVER touch IdempotencyStoreInterface
        $bus->execute(new OperationRequest(
            operation: UserSetPasswordOperation::NAME,
            input: [
                'user_id' => $createdUser['id'],
                'password' => 'AnotherSecretPassword!2026',
            ],
            context: new ExecutionContext($admin, 'corr-idem-pw-1', idempotencyKey: 'idem-set-pw-key'),
        ));
        self::assertSame([], $spyStore->gets());
        self::assertSame([], $spyStore->puts());

        // 4. Control check: non-credential mutating operation DOES use IdempotencyStoreInterface
        $bus->execute(new OperationRequest(
            operation: RoleCreateOperation::NAME,
            input: ['name' => 'viewer', 'label' => 'Viewer', 'permissions' => ['user.read']],
            context: new ExecutionContext($admin, 'corr-idem-role-1', idempotencyKey: 'idem-role-key'),
        ));
        $puts = $spyStore->puts();
        self::assertCount(1, $spyStore->gets());
        self::assertCount(1, $puts);
        self::assertSame([RoleCreateOperation::NAME], array_column($puts, 'operation'));
        self::assertSame(['idem-role-key'], array_column($puts, 'key'));
    }

    public function testDuplicateUserExceptionIsLoggedAtDebugByOperationBus(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-14T09:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $now = $clock->now();
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        $loggerFactory = new SpyLoggerChannelFactory();
        $bus = new OperationBus(
            registry: $this->getService($container, OperationRegistry::class),
            policyEnforcer: $this->getService($container, PolicyEnforcerInterface::class),
            schemaValidator: $this->getService($container, SchemaValidatorInterface::class),
            auditLogger: $this->getService($container, AuditLoggerInterface::class),
            clock: $clock,
            loggerFactory: $loggerFactory,
        );

        $this->assertThrows(DuplicateUserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                operation: UserCreateOperation::NAME,
                input: [
                    'username' => 'admin',
                    'email' => 'other@example.com',
                ],
                context: new ExecutionContext($admin, 'corr-dup-user'),
            ));
        });

        $records = $loggerFactory->records();
        self::assertCount(1, $records);
        self::assertSame(OperationBus::LOG_CHANNEL, $records[0]['channel']);
        self::assertSame('debug', $records[0]['level']);
        self::assertSame(UserCreateOperation::NAME, $records[0]['context']['operation'] ?? null);
        self::assertSame(DuplicateUserException::class, $records[0]['context']['exception'] ?? null);
        self::assertSame(DomainErrorCategory::Conflict->value, $records[0]['context']['error_category'] ?? null);
    }

    public function testClientErrorSubclassesAcrossOperationsLogAtDebugNeverError(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-14T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $tokenManager = $this->getService($container, AgentTokenManager::class);

        $roles->save(new Role('role-admin', 'admin', 'Administrator', ['*']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['user.read']));

        $now = $clock->now();
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $users->save(new User('usr-editor', 'editor', 'editor@example.com', true, ['role-editor'], $now, $now));
        $tokenManager->issue('existing-bot', ['user.read'], id: 'tok-existing');

        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);
        $superAgent = new AuthenticatedActor('tok-super', ActorType::Agent, scopes: ['*']);

        $loggerFactory = new SpyLoggerChannelFactory();
        $bus = new OperationBus(
            registry: $this->getService($container, OperationRegistry::class),
            policyEnforcer: $this->getService($container, PolicyEnforcerInterface::class),
            schemaValidator: $this->getService($container, SchemaValidatorInterface::class),
            auditLogger: $this->getService($container, AuditLoggerInterface::class),
            clock: $clock,
            loggerFactory: $loggerFactory,
        );

        /** @var list<array{0: string, 1: array<string, mixed>, 2: AuthenticatedActor, 3: class-string<\Throwable>, 4: DomainErrorCategory}> $cases */
        $cases = [
            // NotFound cases
            [AgentTokenRevokeOperation::NAME, ['token_id' => 'tok-missing'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserSetPasswordOperation::NAME, ['user_id' => 'usr-missing', 'username' => 'missing', 'password' => 'StrongPass!1234'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserSetPasswordOperation::NAME, ['user_id' => 'usr-missing', 'password' => 'StrongPass!1234'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserSetPasswordOperation::NAME, ['username' => 'missing-user', 'password' => 'StrongPass!1234'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserUpdateOperation::NAME, ['user_id' => 'usr-missing', 'active' => false], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserRevokeRoleOperation::NAME, ['user_id' => 'usr-missing', 'role_id' => 'role-editor'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserRevokeRoleOperation::NAME, ['user_id' => 'usr-editor', 'role_id' => 'role-missing'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserAssignRoleOperation::NAME, ['user_id' => 'usr-missing', 'role_id' => 'role-editor'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [UserAssignRoleOperation::NAME, ['user_id' => 'usr-editor', 'role_id' => 'role-missing'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [RoleUpdateOperation::NAME, ['role_id' => 'role-missing', 'label' => 'Missing'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],
            [RoleDeleteOperation::NAME, ['role_id' => 'role-missing'], $admin, ResourceNotFoundException::class, DomainErrorCategory::NotFound],

            // Conflict cases
            [RoleCreateOperation::NAME, ['id' => 'role-editor', 'name' => 'unique-name', 'label' => 'Dup ID'], $admin, ResourceConflictException::class, DomainErrorCategory::Conflict],
            [RoleCreateOperation::NAME, ['name' => 'editor', 'label' => 'Dup Name'], $admin, ResourceConflictException::class, DomainErrorCategory::Conflict],
            [AgentTokenCreateOperation::NAME, ['id' => 'tok-existing', 'name' => 'dup-bot', 'scopes' => ['user.read']], $admin, ResourceConflictException::class, DomainErrorCategory::Conflict],
            [RoleDeleteOperation::NAME, ['role_id' => 'role-editor'], $admin, ResourceConflictException::class, DomainErrorCategory::Conflict],

            // InvalidState (lockout / self-deactivation) cases
            [UserUpdateOperation::NAME, ['user_id' => 'usr-admin', 'active' => false], $admin, InvalidUserStateException::class, DomainErrorCategory::InvalidState],
            [UserUpdateOperation::NAME, ['user_id' => 'usr-admin', 'active' => false], $superAgent, InvalidUserStateException::class, DomainErrorCategory::InvalidState],
            [UserRevokeRoleOperation::NAME, ['user_id' => 'usr-admin', 'role_id' => 'role-admin'], $admin, InvalidUserStateException::class, DomainErrorCategory::InvalidState],
            [RoleUpdateOperation::NAME, ['role_id' => 'role-admin', 'permissions' => ['user.read']], $admin, InvalidUserStateException::class, DomainErrorCategory::InvalidState],
            [RoleDeleteOperation::NAME, ['role_id' => 'role-admin'], $admin, InvalidUserStateException::class, DomainErrorCategory::InvalidState],
        ];

        foreach ($cases as $index => [$operation, $input, $actor, $expectedException, $expectedCategory]) {
            $loggerFactory->clear();

            $this->assertThrows($expectedException, static function () use ($bus, $operation, $input, $actor, $index): void {
                $bus->execute(new OperationRequest(
                    operation: $operation,
                    input: $input,
                    context: new ExecutionContext($actor, 'corr-client-err-' . $index),
                ));
            });

            $records = $loggerFactory->records();
            self::assertCount(
                1,
                $records,
                sprintf('Expected exactly 1 debug log record for case #%d (%s).', $index, $operation),
            );
            self::assertSame(OperationBus::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame('debug', $records[0]['level']);
            self::assertSame($operation, $records[0]['context']['operation'] ?? null);
            self::assertSame($expectedException, $records[0]['context']['exception'] ?? null);
            self::assertSame($expectedCategory->value, $records[0]['context']['error_category'] ?? null);
        }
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
     * @param array<string, mixed> $input
     */
    private function assertThrowsValidation(
        OperationBus $bus,
        string $operation,
        array $input,
        AuthenticatedActor $actor,
    ): void {
        $this->assertThrows(ValidationException::class, static function () use ($bus, $operation, $input, $actor): void {
            $bus->execute(new OperationRequest($operation, $input, new ExecutionContext($actor, 'corr-val')));
        });
    }

    /**
     * @param class-string<\Throwable> $expectedClass
     * @param callable(): void $callback
     */
    private function assertThrows(string $expectedClass, callable $callback): void
    {
        try {
            $callback();
            self::fail(sprintf('Expected %s to be thrown.', $expectedClass));
        } catch (\Throwable $e) {
            self::assertInstanceOf($expectedClass, $e);
        }
    }
}
