<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\AuthWhoamiOperation;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PHPUnit\Framework\TestCase;

final class AuthWhoamiOperationTest extends TestCase
{
    private DatabaseRoleRepository $roles;
    private DatabaseUserRepository $users;
    private AuthWhoamiOperation $operation;
    private JsonSchemaValidator $validator;

    protected function setUp(): void
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();

        $this->roles = new DatabaseRoleRepository($connection);
        $this->users = new DatabaseUserRepository($connection);
        $this->operation = new AuthWhoamiOperation($this->roles, $this->users);
        $this->validator = new JsonSchemaValidator();
    }

    public function testMetadataMatchesPublicContractAndInputValidation(): void
    {
        $meta = $this->operation->metadata();

        self::assertSame('auth.whoami', $meta->name);
        self::assertSame(
            'Return the currently authenticated PhrameCMS actor identity, type, scopes, roles, and effective permissions (useful to verify access and connectivity).',
            $meta->description,
        );
        self::assertSame([
            'type' => 'object',
            'properties' => [],
            'additionalProperties' => false,
        ], $meta->inputSchema);
        self::assertSame([
            'type' => 'object',
            'required' => [
                'actor_id',
                'actor_type',
                'display_label',
                'on_behalf_of',
                'scopes',
                'roles',
                'effective_permissions',
            ],
            'properties' => [
                'actor_id' => ['type' => 'string'],
                'actor_type' => [
                    'type' => 'string',
                    'enum' => ['human', 'agent', 'system'],
                ],
                'display_label' => ['type' => 'string'],
                'on_behalf_of' => ['type' => ['string', 'null']],
                'scopes' => [
                    'type' => 'array',
                    'items' => ['type' => 'string'],
                ],
                'roles' => [
                    'type' => 'array',
                    'items' => ['type' => 'string'],
                ],
                'effective_permissions' => [
                    'type' => 'array',
                    'items' => ['type' => 'string'],
                ],
            ],
            'additionalProperties' => false,
        ], $meta->outputSchema);
        self::assertSame([], $meta->requiredPermissions);
        self::assertFalse($meta->mutatesState);
        self::assertFalse($meta->supportsDryRun);

        self::assertTrue($this->validator->validate([], $meta->inputSchema)->isValid());
        self::assertFalse($this->validator->validate(['unexpected' => true], $meta->inputSchema)->isValid());
    }

    public function testZeroScopeAgentTokenExecutesViaOperationBusAndReturnsEmptyPermissions(): void
    {
        $bus = $this->createOperationBus();

        $agent = new AuthenticatedActor(
            id: 'tok-zero-scope',
            type: ActorType::Agent,
            scopes: [],
            onBehalfOf: null,
            sessionId: 'sess-agent-secret-0',
            roleIds: [],
            displayName: 'Zero-Scope Probe Bot',
        );

        $result = $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($agent, 'corr-agent-empty'),
        ));

        self::assertFalse($result->dryRun);
        self::assertSame([
            'actor_id' => 'tok-zero-scope',
            'actor_type' => 'agent',
            'display_label' => 'Zero-Scope Probe Bot',
            'on_behalf_of' => null,
            'scopes' => [],
            'roles' => [],
            'effective_permissions' => [],
        ], $result->data);
        self::assertTrue($this->validator->validate($result->data, $this->operation->metadata()->outputSchema)->isValid());

        // Dry-run and unexpected inputs are rejected by OperationBus
        try {
            $bus->execute(new OperationRequest(
                operation: AuthWhoamiOperation::NAME,
                input: [],
                context: new ExecutionContext($agent, 'corr-agent-dryrun', dryRun: true),
            ));
            self::fail('Expected ValidationException when dryRun is requested on auth.whoami.');
        } catch (ValidationException) {
            $this->addToAssertionCount(1);
        }

        try {
            $bus->execute(new OperationRequest(
                operation: AuthWhoamiOperation::NAME,
                input: ['extra' => 'forbidden'],
                context: new ExecutionContext($agent, 'corr-agent-extra'),
            ));
            self::fail('Expected ValidationException for additionalProperties on auth.whoami.');
        } catch (ValidationException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testAgentActorWithExplicitScopesOnBehalfOfAndRoleIdsNeverLeaksHumanRoles(): void
    {
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*', 'user.admin']));
        $this->users->save(new User(
            id: 'usr-admin',
            username: 'rootadmin',
            email: 'admin@example.com',
            active: true,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$never-leak-hash',
        ));
        // Even if a user record shares the agent's ID and is inactive with super-admin roles,
        // ActorType::Agent MUST NOT query UserRepository or inherit any roles.
        $this->users->save(new User(
            id: 'tok-agent-1',
            username: 'shadow-inactive',
            email: 'shadow@example.com',
            active: false,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$shadow-secret',
        ));

        $agent = new AuthenticatedActor(
            id: 'tok-agent-1',
            type: ActorType::Agent,
            scopes: ['entity.content.read', 'entity.content.read', 'config.read'],
            onBehalfOf: 'usr-admin',
            sessionId: 'sess-agent-secret-1',
            roleIds: ['role-superadmin'],
            displayName: 'Drafting Agent',
        );

        $result = $this->operation->execute([], new ExecutionContext($agent, 'corr-agent-scoped'));

        self::assertFalse($result->dryRun);
        self::assertSame([
            'actor_id' => 'tok-agent-1',
            'actor_type' => 'agent',
            'display_label' => 'Drafting Agent',
            'on_behalf_of' => 'usr-admin',
            'scopes' => ['entity.content.read', 'entity.content.read', 'config.read'],
            'roles' => [],
            'effective_permissions' => ['entity.content.read', 'config.read'],
        ], $result->data);
        self::assertTrue($this->validator->validate($result->data, $this->operation->metadata()->outputSchema)->isValid());

        $encoded = json_encode($result->data, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('sess-agent-secret-1', $encoded);
        self::assertStringNotContainsString('role-superadmin', $encoded);
        self::assertStringNotContainsString('user.admin', $encoded);
        self::assertStringNotContainsString('never-leak-hash', $encoded);
        self::assertStringNotContainsString('shadow-secret', $encoded);
    }

    public function testHumanActorResolvesRolesFromAuthenticatedActorAndDeduplicatesPermissions(): void
    {
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.article.read', 'entity.article.write']));
        $this->roles->save(new Role('role-reviewer', 'reviewer', 'Reviewer', ['entity.article.read', 'entity.article.publish']));
        $this->roles->save(new Role('role-db-only', 'db_only', 'DB Only', ['system.admin']));

        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: ['role-db-only'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$alice-secret-hash',
        ));

        // Explicit roleIds on AuthenticatedActor take precedence over DB roleIds (matching RbacPolicyEnforcer),
        // duplicate roleIds are deduplicated, unknown roleIds are ignored safely, and scopes are merged + deduplicated.
        $human = new AuthenticatedActor(
            id: 'usr-alice',
            type: ActorType::Human,
            scopes: ['entity.article.write', 'audit.read', 'audit.read'],
            onBehalfOf: null,
            sessionId: 'sess-human-secret-1',
            roleIds: ['role-editor', 'role-editor', 'role-missing', 'role-reviewer'],
            displayName: 'Alice Editor',
        );

        $result = $this->operation->execute([], new ExecutionContext($human, 'corr-human-explicit'));

        self::assertFalse($result->dryRun);
        self::assertSame([
            'actor_id' => 'usr-alice',
            'actor_type' => 'human',
            'display_label' => 'Alice Editor',
            'on_behalf_of' => null,
            'scopes' => ['entity.article.write', 'audit.read', 'audit.read'],
            'roles' => ['role-editor', 'role-missing', 'role-reviewer'],
            'effective_permissions' => [
                'entity.article.read',
                'entity.article.write',
                'entity.article.publish',
                'audit.read',
            ],
        ], $result->data);
        self::assertTrue($this->validator->validate($result->data, $this->operation->metadata()->outputSchema)->isValid());

        $encoded = json_encode($result->data, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('sess-human-secret-1', $encoded);
        self::assertStringNotContainsString('alice-secret-hash', $encoded);
        self::assertStringNotContainsString('system.admin', $encoded);
    }

    public function testHumanActorFallsBackToUserRepositoryRolesAndDeniesInactiveUser(): void
    {
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-author', 'author', 'Author', ['entity.article.create_draft', 'entity.article.read']));
        $this->roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));

        $this->users->save(new User(
            id: 'usr-bob',
            username: 'bob',
            email: 'bob@example.com',
            active: true,
            roleIds: ['role-author'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$bob-secret-hash',
        ));
        $this->users->save(new User(
            id: 'usr-inactive',
            username: 'mallory',
            email: 'mallory@example.com',
            active: false,
            roleIds: ['role-admin'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$mallory-secret-hash',
        ));

        // AuthenticatedActor with empty roleIds falls back to UserRepository
        $actorEmptyRoles = new AuthenticatedActor(
            id: 'usr-bob',
            type: ActorType::Human,
            scopes: ['config.read'],
            sessionId: 'sess-bob-secret',
            roleIds: [],
            displayName: 'Bob Author',
        );

        $result = $this->operation->execute([], new ExecutionContext($actorEmptyRoles, 'corr-human-fallback'));
        self::assertSame([
            'actor_id' => 'usr-bob',
            'actor_type' => 'human',
            'display_label' => 'Bob Author',
            'on_behalf_of' => null,
            'scopes' => ['config.read'],
            'roles' => ['role-author'],
            'effective_permissions' => ['entity.article.create_draft', 'entity.article.read', 'config.read'],
        ], $result->data);
        self::assertTrue($this->validator->validate($result->data, $this->operation->metadata()->outputSchema)->isValid());

        // Plain ActorInterface (not AuthenticatedActor) also resolves roles from UserRepository
        $plainHuman = $this->createPlainActor('usr-bob', ActorType::Human, ['user.read'], null, 'sess-plain-secret');
        $plainResult = $this->operation->execute([], new ExecutionContext($plainHuman, 'corr-human-plain'));
        self::assertSame('usr-bob', $plainResult->data['display_label']);
        self::assertSame(['role-author'], $plainResult->data['roles']);
        self::assertSame(
            ['entity.article.create_draft', 'entity.article.read', 'user.read'],
            $plainResult->data['effective_permissions'],
        );

        // Inactive human user is denied with AuthorizationException even when roleIds are supplied
        $inactiveHuman = new AuthenticatedActor(
            id: 'usr-inactive',
            type: ActorType::Human,
            scopes: ['*'],
            roleIds: ['role-admin'],
        );

        try {
            $this->operation->execute([], new ExecutionContext($inactiveHuman, 'corr-human-inactive'));
            self::fail('Expected AuthorizationException for inactive human user.');
        } catch (AuthorizationException $e) {
            self::assertSame('usr-inactive', $e->actorId());
            self::assertSame('auth.whoami', $e->operation());
            self::assertSame([], $e->requiredPermissions());
            self::assertStringContainsString('User account is inactive.', $e->getMessage());
        }

        // Works without UserRepositoryInterface using actor roleIds directly
        $operationWithoutUsers = new AuthWhoamiOperation($this->roles);
        $actorNoRepo = new AuthenticatedActor(
            id: 'usr-inactive',
            type: ActorType::Human,
            roleIds: ['role-author'],
        );
        $noRepoResult = $operationWithoutUsers->execute([], new ExecutionContext($actorNoRepo, 'corr-no-user-repo'));
        self::assertSame(['role-author'], $noRepoResult->data['roles']);
        self::assertSame(['entity.article.create_draft', 'entity.article.read'], $noRepoResult->data['effective_permissions']);

        // Human actor not found in UserRepository still succeeds with explicit scopes/roles
        $unknownUser = new AuthenticatedActor(
            id: 'usr-ephemeral',
            type: ActorType::Human,
            scopes: ['config.read'],
            roleIds: ['role-author'],
        );
        $ephemeralResult = $this->operation->execute([], new ExecutionContext($unknownUser, 'corr-ephemeral'));
        self::assertSame(['role-author'], $ephemeralResult->data['roles']);
        self::assertSame(
            ['entity.article.create_draft', 'entity.article.read', 'config.read'],
            $ephemeralResult->data['effective_permissions'],
        );
    }

    public function testDisplayLabelResolutionUsesDisplayableInterfaceAndFallsBackToActorId(): void
    {
        $displayableActor = new class ('usr-custom-1', 'Custom Display Label') implements ActorInterface, DisplayableInterface {
            public function __construct(
                private readonly string $id,
                private readonly string $label,
            ) {}

            public function id(): string
            {
                return $this->id;
            }

            public function type(): ActorType
            {
                return ActorType::Agent;
            }

            public function scopes(): array
            {
                return ['user.read'];
            }

            public function onBehalfOf(): ?string
            {
                return null;
            }

            public function sessionId(): string
            {
                return 'sess-displayable-secret';
            }

            public function displayLabel(): string
            {
                return $this->label;
            }
        };

        $displayableResult = $this->operation->execute([], new ExecutionContext($displayableActor, 'corr-displayable'));
        self::assertSame('Custom Display Label', $displayableResult->data['display_label']);
        self::assertSame('usr-custom-1', $displayableResult->data['actor_id']);

        // AuthenticatedActor without displayName falls back to actor id via DisplayableInterface::displayLabel()
        $authenticatedNoName = new AuthenticatedActor('tok-noname', ActorType::Agent);
        $noNameResult = $this->operation->execute([], new ExecutionContext($authenticatedNoName, 'corr-noname'));
        self::assertSame('tok-noname', $noNameResult->data['display_label']);

        // Non-DisplayableInterface ActorInterface falls back directly to $actor->id()
        $plainActor = $this->createPlainActor('tok-plain-id', ActorType::Agent);
        $plainResult = $this->operation->execute([], new ExecutionContext($plainActor, 'corr-plain-fallback'));
        self::assertSame('tok-plain-id', $plainResult->data['display_label']);
        self::assertSame('tok-plain-id', $plainResult->data['actor_id']);
    }

    public function testSystemActorBehaviorAndNeverLeaksSessionId(): void
    {
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*']));

        $systemActor = new AuthenticatedActor(
            id: 'sys-cron',
            type: ActorType::System,
            scopes: ['schema.migrate', 'schema.migrate', 'cache.clear'],
            onBehalfOf: null,
            sessionId: 'sess-top-secret-system-token-12345',
            roleIds: ['role-superadmin'],
            displayName: 'System Scheduler',
        );

        $result = $this->operation->execute([], new ExecutionContext($systemActor, 'corr-system-whoami'));

        self::assertFalse($result->dryRun);
        self::assertSame([
            'actor_id' => 'sys-cron',
            'actor_type' => 'system',
            'display_label' => 'System Scheduler',
            'on_behalf_of' => null,
            'scopes' => ['schema.migrate', 'schema.migrate', 'cache.clear'],
            'roles' => [],
            'effective_permissions' => ['schema.migrate', 'cache.clear'],
        ], $result->data);
        self::assertTrue($this->validator->validate($result->data, $this->operation->metadata()->outputSchema)->isValid());

        self::assertSame(
            ['actor_id', 'actor_type', 'display_label', 'on_behalf_of', 'scopes', 'roles', 'effective_permissions'],
            array_keys($result->data),
        );
        self::assertArrayNotHasKey('session_id', $result->data);
        self::assertArrayNotHasKey('sessionId', $result->data);
        self::assertStringNotContainsString(
            'sess-top-secret-system-token-12345',
            json_encode($result->data, JSON_THROW_ON_ERROR),
        );

        // OperationBus + RbacPolicyEnforcer still gates ActorType::System outside internal system contexts
        $bus = $this->createOperationBus();
        $this->expectException(AuthorizationException::class);
        $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($systemActor, 'corr-system-blocked'),
        ));
    }

    public function testAnonymousActorResolvesExclusivelyFromRoleAnonymousAndNeverQueriesUserRepository(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*', 'user.admin']));

        $spyUsers = new class ($this->users) implements UserRepositoryInterface {
            public int $findByIdCalls = 0;

            public function __construct(private readonly UserRepositoryInterface $inner) {}

            public function findById(string $id): ?User
            {
                $this->findByIdCalls++;

                return $this->inner->findById($id);
            }

            public function findByUsername(string $username): ?User
            {
                return $this->inner->findByUsername($username);
            }

            public function findByEmail(string $email): ?User
            {
                return $this->inner->findByEmail($email);
            }

            public function list(int $limit = 50, int $offset = 0): array
            {
                return $this->inner->list($limit, $offset);
            }

            public function save(User $user): void
            {
                $this->inner->save($user);
            }

            public function assignRole(string $userId, string $roleId): void
            {
                $this->inner->assignRole($userId, $roleId);
            }

            public function revokeRole(string $userId, string $roleId): void
            {
                $this->inner->revokeRole($userId, $roleId);
            }
        };

        $operation = new AuthWhoamiOperation($this->roles, $spyUsers);
        $registry = new OperationRegistry();
        $registry->register($operation);
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new RbacPolicyEnforcer($this->roles, $spyUsers),
            schemaValidator: $this->validator,
            auditLogger: new InMemoryAuditLogger(),
        );

        $anonymous = AuthenticatedActor::anonymous();

        // 1. Without role_anonymous and without shadow user -> roles: [], effective_permissions: []
        $withoutRoleResult = $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($anonymous, 'corr-anon-no-role'),
        ));
        self::assertSame([
            'actor_id' => 'anonymous',
            'actor_type' => 'human',
            'display_label' => 'Anonymous',
            'on_behalf_of' => null,
            'scopes' => [],
            'roles' => [],
            'effective_permissions' => [],
        ], $withoutRoleResult->data);
        self::assertTrue($this->validator->validate($withoutRoleResult->data, $operation->metadata()->outputSchema)->isValid());
        self::assertSame(0, $spyUsers->findByIdCalls);

        // 2. With shadow INACTIVE User(id: 'anonymous') and no role_anonymous -> still allowed, never queries users
        $this->users->save(new User(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            username: 'anonymous',
            email: 'anon@example.com',
            active: false,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));
        $inactiveShadowNoRole = $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($anonymous, 'corr-anon-inactive-no-role'),
        ));
        self::assertSame([], $inactiveShadowNoRole->data['roles']);
        self::assertSame([], $inactiveShadowNoRole->data['effective_permissions']);
        self::assertSame(0, $spyUsers->findByIdCalls);

        // 3. With role_anonymous AND shadow INACTIVE User(id: 'anonymous') -> resolves role_anonymous only
        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published', 'entity.content.article.read_published'],
        ));
        $inactiveShadowWithRole = $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($anonymous, 'corr-anon-inactive-with-role'),
        ));
        self::assertSame([AuthenticatedActor::ANONYMOUS_ROLE_ID], $inactiveShadowWithRole->data['roles']);
        self::assertSame(['entity.content.article.read_published'], $inactiveShadowWithRole->data['effective_permissions']);
        self::assertTrue($this->validator->validate($inactiveShadowWithRole->data, $operation->metadata()->outputSchema)->isValid());
        self::assertSame(0, $spyUsers->findByIdCalls);

        // 4. With shadow ACTIVE User(id: 'anonymous') holding superadmin role -> never inherits user roles
        $this->users->save(new User(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            username: 'anonymous',
            email: 'anon@example.com',
            active: true,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));
        $activeShadowWithRole = $bus->execute(new OperationRequest(
            operation: AuthWhoamiOperation::NAME,
            input: [],
            context: new ExecutionContext($anonymous, 'corr-anon-active-with-role'),
        ));
        self::assertSame([AuthenticatedActor::ANONYMOUS_ROLE_ID], $activeShadowWithRole->data['roles']);
        self::assertSame(['entity.content.article.read_published'], $activeShadowWithRole->data['effective_permissions']);
        self::assertSame(0, $spyUsers->findByIdCalls);
    }

    private function createOperationBus(): OperationBus
    {
        $registry = new OperationRegistry();
        $registry->register($this->operation);

        return new OperationBus(
            registry: $registry,
            policyEnforcer: new RbacPolicyEnforcer($this->roles, $this->users),
            schemaValidator: $this->validator,
            auditLogger: new InMemoryAuditLogger(),
        );
    }

    /**
     * @param list<string> $scopes
     */
    private function createPlainActor(
        string $id,
        ActorType $type,
        array $scopes = [],
        ?string $onBehalfOf = null,
        ?string $sessionId = null,
    ): ActorInterface {
        return new class ($id, $type, $scopes, $onBehalfOf, $sessionId) implements ActorInterface {
            /**
             * @param list<string> $scopes
             */
            public function __construct(
                private readonly string $id,
                private readonly ActorType $type,
                private readonly array $scopes,
                private readonly ?string $onBehalfOf,
                private readonly ?string $sessionId,
            ) {}

            public function id(): string
            {
                return $this->id;
            }

            public function type(): ActorType
            {
                return $this->type;
            }

            public function scopes(): array
            {
                return $this->scopes;
            }

            public function onBehalfOf(): ?string
            {
                return $this->onBehalfOf;
            }

            public function sessionId(): ?string
            {
                return $this->sessionId;
            }
        };
    }
}
