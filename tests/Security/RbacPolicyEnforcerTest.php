<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RbacPolicyEnforcerTest extends TestCase
{
    private InMemoryConnection $connection;
    private DatabaseRoleRepository $roles;
    private DatabaseUserRepository $users;
    private RbacPolicyEnforcer $enforcer;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();
        $this->roles = new DatabaseRoleRepository($this->connection);
        $this->users = new DatabaseUserRepository($this->connection);
        $this->enforcer = new RbacPolicyEnforcer($this->roles, $this->users);
    }

    public function testHumanActorWithRolePermissionIsAllowedAndMissingPermissionThrows(): void
    {
        $this->roles->save(new Role(
            id: 'role-editor',
            name: 'editor',
            label: 'Editor',
            permissions: ['entity.content.article.create_draft', 'entity.content.article.read'],
        ));

        $human = new AuthenticatedActor(
            id: 'usr-editor',
            type: ActorType::Human,
            scopes: ['config.read'],
            roleIds: ['role-editor', 'role-editor'],
        );

        $this->enforcer->assertAllowed($human, 'article.draft', ['entity.content.article.create_draft']);
        $this->enforcer->assertAllowed($human, 'article.combo', [
            'entity.content.article.create_draft',
            'entity.content.article.read',
            'config.read',
        ]);
        $this->enforcer->assertAllowed($human, 'public.ping', []);

        try {
            $this->enforcer->assertAllowed($human, 'article.publish', [
                'entity.content.article.create_draft',
                'entity.content.article.publish',
            ]);
            self::fail('Expected AuthorizationException when human lacks required permission.');
        } catch (AuthorizationException $e) {
            self::assertSame('usr-editor', $e->actorId());
            self::assertSame('article.publish', $e->operation());
            self::assertSame(
                ['entity.content.article.create_draft', 'entity.content.article.publish'],
                $e->requiredPermissions(),
            );
            self::assertStringContainsString('entity.content.article.publish', $e->getMessage());
        }
    }

    public function testHumanActorResolvesRolesFromUserRepositoryAndRejectsInactiveUsers(): void
    {
        $this->roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $this->roles->save(new Role('role-author', 'author', 'Author', ['entity.content.article.create_draft']));

        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User('usr-active', 'alice', 'alice@example.com', true, ['role-author'], $now, $now));
        $this->users->save(new User('usr-noroles', 'charlie', 'charlie@example.com', true, [], $now, $now));
        $this->users->save(new User('usr-inactive', 'bob', 'bob@example.com', false, ['role-admin'], $now, $now));

        // Generic ActorInterface (not AuthenticatedActor) resolves roles from UserRepository
        $genericHuman = new class ('usr-active') implements ActorInterface {
            public function __construct(private readonly string $id) {}

            public function id(): string
            {
                return $this->id;
            }

            public function type(): ActorType
            {
                return ActorType::Human;
            }

            public function scopes(): array
            {
                return [];
            }

            public function onBehalfOf(): ?string
            {
                return null;
            }

            public function sessionId(): ?string
            {
                return null;
            }
        };

        $this->enforcer->assertAllowed($genericHuman, 'article.draft', ['entity.content.article.create_draft']);

        // Also works with AuthenticatedActor when roleIds is empty and UserRepository has roles
        $actorWithoutRoleIds = new AuthenticatedActor('usr-active', ActorType::Human);
        $this->enforcer->assertAllowed($actorWithoutRoleIds, 'article.draft', ['entity.content.article.create_draft']);

        // Existing roleIds on AuthenticatedActor are preserved when UserRepository record has empty roleIds
        $actorWithExplicitRoleIds = new AuthenticatedActor('usr-noroles', ActorType::Human, roleIds: ['role-author']);
        $this->enforcer->assertAllowed($actorWithExplicitRoleIds, 'article.draft', ['entity.content.article.create_draft']);

        // Unknown role ID grants nothing (deny-by-default)
        $unknownRoleActor = new AuthenticatedActor('usr-no-role', ActorType::Human, roleIds: ['role-does-not-exist']);
        try {
            $this->enforcer->assertAllowed($unknownRoleActor, 'article.draft', ['entity.content.article.create_draft']);
            self::fail('Expected AuthorizationException for unknown role.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }

        // Unknown role ID before a valid role ID is skipped without aborting resolution of later roles
        $missingThenValidRoleActor = new AuthenticatedActor(
            id: 'usr-missing-then-valid',
            type: ActorType::Human,
            roleIds: ['role-does-not-exist', 'role-author'],
        );
        $this->enforcer->assertAllowed($missingThenValidRoleActor, 'article.draft', ['entity.content.article.create_draft']);

        // Inactive user is denied even when assigned super-admin role and even on empty requiredPermissions
        $inactiveActor = new AuthenticatedActor('usr-inactive', ActorType::Human, roleIds: ['role-admin']);
        try {
            $this->enforcer->assertAllowed($inactiveActor, 'system.status', []);
            self::fail('Expected AuthorizationException for inactive human user.');
        } catch (AuthorizationException $e) {
            self::assertStringContainsString('inactive', $e->getMessage());
        }
    }

    public function testEnforcerWorksWithoutUserRepositoryUsingActorRoleIds(): void
    {
        $this->roles->save(new Role('role-reader', 'reader', 'Reader', ['entity.content.read']));
        $enforcerWithoutUsers = new RbacPolicyEnforcer($this->roles);

        $human = new AuthenticatedActor('usr-1', ActorType::Human, roleIds: ['role-reader']);
        $enforcerWithoutUsers->assertAllowed($human, 'content.read', ['entity.content.read']);

        $this->expectException(AuthorizationException::class);
        $enforcerWithoutUsers->assertAllowed($human, 'content.write', ['entity.content.write']);
    }

    public function testAgentActorIsStrictlyBoundToExplicitScopesAndNeverInheritsAdminOnBehalfOf(): void
    {
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*']));
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User(
            id: 'usr-admin',
            username: 'rootadmin',
            email: 'admin@example.com',
            active: true,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));

        // Even if onBehalfOf is an admin user AND even if roleIds was populated on the actor,
        // ActorType::Agent MUST strictly honor only its explicit token scopes.
        $agent = new AuthenticatedActor(
            id: 'tok-agent-1',
            type: ActorType::Agent,
            scopes: ['entity.content.article.create_draft'],
            onBehalfOf: 'usr-admin',
            sessionId: 'sess-mcp-1',
            roleIds: ['role-superadmin'],
        );

        $this->enforcer->assertAllowed($agent, 'article.create_draft', ['entity.content.article.create_draft']);
        $this->enforcer->assertAllowed($agent, 'public.ping', []);

        $this->expectException(AuthorizationException::class);
        $this->enforcer->assertAllowed($agent, 'article.publish', ['entity.content.article.publish']);
    }

    public function testSystemActorRequiresExplicitInternalSystemContext(): void
    {
        $systemActor = new AuthenticatedActor('system', ActorType::System);

        // Allowed when internal_system === true
        $this->enforcer->assertAllowed(
            $systemActor,
            'schema.migrate',
            ['schema.modify', 'user.admin'],
            [RbacPolicyEnforcer::INTERNAL_SYSTEM_CONTEXT_KEY => true],
        );

        // Denied when context omits internal_system or uses non-boolean-true values
        foreach ([
            [],
            [RbacPolicyEnforcer::INTERNAL_SYSTEM_CONTEXT_KEY => false],
            [RbacPolicyEnforcer::INTERNAL_SYSTEM_CONTEXT_KEY => 1],
            [RbacPolicyEnforcer::INTERNAL_SYSTEM_CONTEXT_KEY => 'true'],
        ] as $invalidContext) {
            try {
                $this->enforcer->assertAllowed($systemActor, 'public.ping', [], $invalidContext);
                self::fail('Expected AuthorizationException for System actor without strict internal_system=true.');
            } catch (AuthorizationException $e) {
                self::assertSame('system', $e->actorId());
                self::assertStringContainsString('internal system', $e->getMessage());
            }
        }
    }

    #[DataProvider('wildcardMatchingProvider')]
    public function testSegmentBoundaryWildcardMatching(string $granted, string $required, bool $expected): void
    {
        self::assertSame($expected, RbacPolicyEnforcer::matchesPermission($granted, $required));

        $agent = new AuthenticatedActor('tok-wildcard', ActorType::Agent, scopes: [$granted]);

        if ($expected) {
            $this->enforcer->assertAllowed($agent, 'test.op', [$required]);
            $this->addToAssertionCount(1);
        } else {
            $this->expectException(AuthorizationException::class);
            $this->enforcer->assertAllowed($agent, 'test.op', [$required]);
        }
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: bool}>
     */
    public static function wildcardMatchingProvider(): iterable
    {
        yield 'exact match' => ['entity.content.article.create_draft', 'entity.content.article.create_draft', true];
        yield 'exact mismatch' => ['entity.content.article.create_draft', 'entity.content.article.publish', false];
        yield 'super-admin star matches any valid permission' => ['*', 'entity.content.article.delete', true];
        yield 'segment wildcard matches direct child' => ['entity.content.*', 'entity.content.read', true];
        yield 'segment wildcard matches nested child' => ['entity.content.*', 'entity.content.article.delete', true];
        yield 'segment wildcard rejects sibling prefix with underscore' => ['entity.content.*', 'entity.content_type.read', false];
        yield 'segment wildcard rejects bare prefix without child' => ['entity.content.*', 'entity.content', false];
        yield 'partial segment wildcard is rejected' => ['entity.content.art*', 'entity.content.article.delete', false];
        yield 'middle wildcard is rejected' => ['entity.*.read', 'entity.content.read', false];
        yield 'leading dot wildcard is rejected' => ['.*', 'entity.read', false];
        yield 'double dot wildcard is rejected' => ['entity..*', 'entity..read', false];
        yield 'empty grant is rejected' => ['', 'entity.read', false];
        yield 'whitespace grant is rejected' => ['   ', 'entity.read', false];
        yield 'leading dot grant is rejected' => ['.entity.read', 'entity.read', false];
        yield 'trailing dot grant is rejected' => ['entity.read.', 'entity.read', false];
        yield 'whitespace inside grant is rejected' => ['entity. read', 'entity. read', false];
        yield 'super-admin star does not match empty required' => ['*', '', false];
        yield 'super-admin star does not match malformed required' => ['*', 'entity..read', false];
        yield 'super-admin star does not match leading dot required' => ['*', '.entity.read', false];
        yield 'super-admin star does not match trailing dot required' => ['*', 'entity.read.', false];
        yield 'super-admin star does not match wildcard required' => ['*', 'entity.*', false];
        yield 'super-admin star does not match whitespace required' => ['*', 'entity. read', false];
    }

    public function testIntegrationWithCoreOperationBus(): void
    {
        $registry = new OperationRegistry();
        $registry->register(new class implements OperationInterface {
            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'article.publish',
                    description: 'Publish article',
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: ['entity.content.article.publish'],
                    mutatesState: true,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: ['published' => true], target: 'art-1');
            }
        });

        $audit = new InMemoryAuditLogger();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $this->enforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $audit,
        );

        $this->roles->save(new Role('role-publisher', 'publisher', 'Publisher', ['entity.content.article.*']));
        $publisher = new AuthenticatedActor('usr-pub', ActorType::Human, roleIds: ['role-publisher']);

        $result = $bus->execute(new OperationRequest(
            operation: 'article.publish',
            input: [],
            context: new ExecutionContext($publisher, 'corr-1'),
        ));
        self::assertSame(['published' => true], $result->data);

        $draftAgent = new AuthenticatedActor(
            id: 'tok-draft',
            type: ActorType::Agent,
            scopes: ['entity.content.article.create_draft'],
            onBehalfOf: 'usr-pub',
        );

        try {
            $bus->execute(new OperationRequest(
                operation: 'article.publish',
                input: [],
                context: new ExecutionContext($draftAgent, 'corr-2'),
            ));
            self::fail('Expected OperationBus to deny agent without publish scope.');
        } catch (AuthorizationException) {
            $records = $audit->all();
            self::assertCount(2, $records);
            self::assertFalse($records[1]->success);
            self::assertSame('tok-draft', $records[1]->actorId);
            self::assertSame(ActorType::Agent, $records[1]->actorType);
        }
    }

    public function testImplementsOperationVisibilityEnforcerInterface(): void
    {
        self::assertInstanceOf(PolicyEnforcerInterface::class, $this->enforcer);
        self::assertInstanceOf(OperationVisibilityEnforcerInterface::class, $this->enforcer);
    }

    #[DataProvider('discoveryPatternMatchingProvider')]
    public function testMatchesDiscoveryPattern(string $granted, string $pattern, bool $expected): void
    {
        self::assertSame($expected, RbacPolicyEnforcer::matchesDiscoveryPattern($granted, $pattern));
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: bool}>
     */
    public static function discoveryPatternMatchingProvider(): iterable
    {
        // Exact concrete grants
        yield 'exact literal match' => ['config.write', 'config.write', true];
        yield 'exact literal mismatch' => ['config.read', 'config.write', false];
        yield 'single-segment config matches config.*.read' => ['config.site.read', 'config.*.read', true];
        yield 'two-segment config matches config.*.read' => ['config.admin.settings.read', 'config.*.read', true];
        yield 'multi-segment config matches config.*.read' => ['config.a.b.c.read', 'config.*.read', true];
        yield 'too-short config grant fails config.*.read' => ['config.read', 'config.*.read', false];
        yield 'wrong trailing segment fails config.*.read' => ['config.admin.settings.write', 'config.*.read', false];
        yield 'bundle create grant matches entity.*.*.create' => ['entity.content.article.create', 'entity.*.*.create', true];
        yield 'bundle delete grant matches entity.*.*.delete' => ['entity.content.article.delete', 'entity.*.*.delete', true];
        yield 'deep grant matches multi-star pattern' => ['entity.content.article.sub.delete', 'entity.*.*.delete', true];
        yield 'too-short grant fails entity.*.*.read' => ['entity.content.read', 'entity.*.*.read', false];
        yield 'backtracking across repeated literal succeeds' => ['a.b.c.b.d', 'a.*.b.d', true];
        yield 'single-segment concrete grant matches bare star pattern' => ['a', '*', true];
        yield 'single-segment concrete grant fails two-star pattern' => ['a', '*.*', false];
        yield 'concrete grant fails trailing star pattern when too short' => ['a.b', 'a.b.*', false];

        // Prefix wildcard grants (<prefix>.*)
        yield 'config.* matches config.*.write' => ['config.*', 'config.*.write', true];
        yield 'config.* matches config.write' => ['config.*', 'config.write', true];
        yield 'config.admin.* matches config.*.write' => ['config.admin.*', 'config.*.write', true];
        yield 'config.admin.* does not match config.write' => ['config.admin.*', 'config.write', false];
        yield 'config.admin.* does not match bare config.admin' => ['config.admin.*', 'config.admin', false];
        yield 'config.admin.* matches config.*' => ['config.admin.*', 'config.*', true];
        yield 'config.admin.write.* does not match exact config.admin.write' => ['config.admin.write.*', 'config.admin.write', false];
        yield 'entity.* matches entity.*.*.delete' => ['entity.*', 'entity.*.*.delete', true];
        yield 'entity.content.* matches entity.*.*.delete' => ['entity.content.*', 'entity.*.*.delete', true];
        yield 'entity.content.article.* matches entity.*.*.delete' => ['entity.content.article.*', 'entity.*.*.delete', true];
        yield 'entity.content.article.delete.* matches entity.*.*.delete' => ['entity.content.article.delete.*', 'entity.*.*.delete', true];
        yield 'entity.content.* does not match config.*.read' => ['entity.content.*', 'config.*.read', false];
        yield 'entity.content.* respects dot boundaries' => ['entity.content.*', 'entity.content_type.*.read', false];
        yield 'single-segment prefix wildcard matches bare star pattern' => ['a.*', '*', true];
        yield 'single-segment prefix wildcard matches two-star pattern' => ['a.*', '*.*', true];
        yield 'single-segment prefix wildcard does not match bare literal' => ['a.*', 'a', false];
        yield 'longer prefix wildcard does not match shorter literal pattern' => ['a.b.c.*', 'a.b', false];

        // Super-admin grant (*)
        yield 'super-admin star matches literal pattern' => ['*', 'config.write', true];
        yield 'super-admin star matches single-star pattern' => ['*', 'config.*.read', true];
        yield 'super-admin star matches multi-star pattern' => ['*', 'entity.*.*.delete', true];
        yield 'super-admin star matches bare star pattern' => ['*', '*', true];

        // Invalid / malformed grants
        yield 'empty grant is rejected' => ['', 'config.read', false];
        yield 'whitespace grant is rejected' => ['   ', 'config.read', false];
        yield 'whitespace in grant is rejected' => ['config. read', 'config.read', false];
        yield 'empty segment in grant is rejected' => ['config..read', 'config.*.read', false];
        yield 'leading dot in grant is rejected' => ['.config.read', 'config.read', false];
        yield 'trailing dot in grant is rejected' => ['config.read.', 'config.read', false];
        yield 'partial segment wildcard in grant is rejected' => ['config.art*', 'config.*.read', false];
        yield 'middle wildcard in grant is rejected' => ['config.*.read', 'config.*.read', false];
        yield 'leading dot wildcard grant is rejected' => ['.*', 'config.read', false];
        yield 'empty segment before wildcard grant is rejected' => ['config..*', 'config.*.read', false];
        yield 'nested wildcard grant is rejected' => ['config.*.*', 'config.*.read', false];

        // Invalid / malformed patterns
        yield 'empty pattern is rejected even for super-admin' => ['*', '', false];
        yield 'whitespace pattern is rejected' => ['*', '   ', false];
        yield 'empty segment in pattern is rejected' => ['*', 'config..read', false];
        yield 'leading dot in pattern is rejected' => ['*', '.config.read', false];
        yield 'trailing dot in pattern is rejected' => ['*', 'config.read.', false];
        yield 'space around star in pattern is rejected' => ['*', 'config. *.read', false];
        yield 'tab whitespace in pattern is rejected' => ['*', "config.\t.read", false];
        yield 'partial segment wildcard suffix in pattern is rejected' => ['*', 'config.art*.read', false];
        yield 'partial segment wildcard prefix in pattern is rejected' => ['*', 'config.*read', false];
        yield 'double star segment in pattern is rejected' => ['*', 'config.**.read', false];
        yield 'empty pattern rejected for concrete grant' => ['config.read', '', false];
        yield 'malformed pattern rejected for concrete grant' => ['config.read', 'config..read', false];
        yield 'empty segment after star in pattern is rejected' => ['*', 'config.*..read', false];
        yield 'trailing empty segment after star in pattern is rejected' => ['*', 'config.*.', false];
        yield 'partial segment wildcard after star in pattern is rejected' => ['*', 'config.*.art*', false];
        yield 'whitespace segment after star in pattern is rejected' => ['*', 'config.*.read ', false];
    }

    public function testCanDiscoverForAgentActors(): void
    {
        $whoamiMeta = self::operationMetadata('auth.whoami', [], []);
        $staticMeta = self::operationMetadata('user.list', ['user.read'], []);
        $configSetMeta = self::operationMetadata('config.set', [], ['config.write', 'config.*.write']);
        $entityDeleteMeta = self::operationMetadata('entity.delete', [], ['entity.*.*.delete']);
        $combinedMeta = self::operationMetadata('entity.purge', ['entity.access'], ['entity.*.*.delete']);

        // Zero-scope agent: sees open ops, hidden from static & dynamic ops
        $zeroScopeAgent = new AuthenticatedActor('tok-zero', ActorType::Agent, scopes: []);
        self::assertTrue($this->enforcer->canDiscover($zeroScopeAgent, $whoamiMeta));
        self::assertFalse($this->enforcer->canDiscover($zeroScopeAgent, $staticMeta));
        self::assertFalse($this->enforcer->canDiscover($zeroScopeAgent, $configSetMeta));
        self::assertFalse($this->enforcer->canDiscover($zeroScopeAgent, $entityDeleteMeta));
        self::assertFalse($this->enforcer->canDiscover($zeroScopeAgent, $combinedMeta));

        // config.set visibility checks
        $configReadOnlyAgent = new AuthenticatedActor('tok-cfg-ro', ActorType::Agent, scopes: ['config.read']);
        self::assertFalse($this->enforcer->canDiscover($configReadOnlyAgent, $configSetMeta));

        foreach ([
            ['config.write'],
            ['config.*'],
            ['config.admin.settings.write'],
            ['*'],
            ['config.read', 'config.admin.settings.write'],
        ] as $allowedScopes) {
            $agent = new AuthenticatedActor('tok-cfg-rw', ActorType::Agent, scopes: $allowedScopes);
            self::assertTrue($this->enforcer->canDiscover($agent, $configSetMeta));
        }

        // entity.delete visibility checks
        $articleReadCreateAgent = new AuthenticatedActor(
            id: 'tok-art-rc',
            type: ActorType::Agent,
            scopes: ['entity.content.article.read', 'entity.content.article.create'],
        );
        self::assertFalse($this->enforcer->canDiscover($articleReadCreateAgent, $entityDeleteMeta));

        foreach ([
            ['entity.content.article.delete'],
            ['entity.content.*'],
            ['entity.*'],
            ['*'],
        ] as $allowedScopes) {
            $agent = new AuthenticatedActor('tok-art-del', ActorType::Agent, scopes: $allowedScopes);
            self::assertTrue($this->enforcer->canDiscover($agent, $entityDeleteMeta));
        }

        // Combined requiredPermissions (AND) + discoveryPermissionPatterns (OR)
        $onlyDynamicAgent = new AuthenticatedActor('tok-dyn-only', ActorType::Agent, scopes: ['entity.content.article.delete']);
        $onlyStaticAgent = new AuthenticatedActor('tok-static-only', ActorType::Agent, scopes: ['entity.access']);
        $bothAgent = new AuthenticatedActor('tok-both', ActorType::Agent, scopes: ['entity.access', 'entity.content.article.delete']);
        self::assertFalse($this->enforcer->canDiscover($onlyDynamicAgent, $combinedMeta));
        self::assertFalse($this->enforcer->canDiscover($onlyStaticAgent, $combinedMeta));
        self::assertTrue($this->enforcer->canDiscover($bothAgent, $combinedMeta));

        // Agent NEVER inherits human role permissions even with admin onBehalfOf and roleIds
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*']));
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User(
            id: 'usr-admin',
            username: 'rootadmin',
            email: 'admin@example.com',
            active: true,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));

        $scopedAgentOnBehalfOfAdmin = new AuthenticatedActor(
            id: 'tok-scoped-admin-obo',
            type: ActorType::Agent,
            scopes: ['config.read'],
            onBehalfOf: 'usr-admin',
            roleIds: ['role-superadmin'],
        );
        self::assertTrue($this->enforcer->canDiscover($scopedAgentOnBehalfOfAdmin, $whoamiMeta));
        self::assertFalse($this->enforcer->canDiscover($scopedAgentOnBehalfOfAdmin, $staticMeta));
        self::assertFalse($this->enforcer->canDiscover($scopedAgentOnBehalfOfAdmin, $configSetMeta));
        self::assertFalse($this->enforcer->canDiscover($scopedAgentOnBehalfOfAdmin, $entityDeleteMeta));
    }

    public function testCanDiscoverForHumanActorsActiveAndInactive(): void
    {
        $whoamiMeta = self::operationMetadata('auth.whoami', [], []);
        $userListMeta = self::operationMetadata('user.list', ['user.read'], []);
        $configSetMeta = self::operationMetadata('config.set', [], ['config.write', 'config.*.write']);
        $entityDeleteMeta = self::operationMetadata('entity.delete', [], ['entity.*.*.delete']);

        $this->roles->save(new Role('role-config-editor', 'config_editor', 'Config Editor', ['config.admin.*']));
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*']));

        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User('usr-active', 'alice', 'alice@example.com', true, ['role-config-editor'], $now, $now));
        $this->users->save(new User('usr-inactive', 'bob', 'bob@example.com', false, ['role-superadmin'], $now, $now));

        // Active human resolves role permissions from UserRepository plus explicit scopes
        $activeHuman = new AuthenticatedActor(
            id: 'usr-active',
            type: ActorType::Human,
            scopes: ['entity.content.article.delete'],
        );
        self::assertTrue($this->enforcer->canDiscover($activeHuman, $whoamiMeta));
        self::assertFalse($this->enforcer->canDiscover($activeHuman, $userListMeta));
        self::assertTrue($this->enforcer->canDiscover($activeHuman, $configSetMeta));
        self::assertTrue($this->enforcer->canDiscover($activeHuman, $entityDeleteMeta));

        // Active human with explicit roleIds and no matching grants is denied dynamic ops
        $noGrantHuman = new AuthenticatedActor('usr-other', ActorType::Human, roleIds: ['role-config-editor']);
        self::assertTrue($this->enforcer->canDiscover($noGrantHuman, $configSetMeta));
        self::assertFalse($this->enforcer->canDiscover($noGrantHuman, $entityDeleteMeta));

        // Inactive human is denied everything, even with super-admin role and even for open ops
        $inactiveHuman = new AuthenticatedActor('usr-inactive', ActorType::Human, roleIds: ['role-superadmin']);
        self::assertFalse($this->enforcer->canDiscover($inactiveHuman, $whoamiMeta));
        self::assertFalse($this->enforcer->canDiscover($inactiveHuman, $userListMeta));
        self::assertFalse($this->enforcer->canDiscover($inactiveHuman, $configSetMeta));
        self::assertFalse($this->enforcer->canDiscover($inactiveHuman, $entityDeleteMeta));
    }

    public function testCanDiscoverForSystemActorIsDeniedAcrossAllOperations(): void
    {
        $whoamiMeta = self::operationMetadata('auth.whoami', [], []);
        $staticMeta = self::operationMetadata('user.list', ['user.read'], []);
        $dynamicMeta = self::operationMetadata('config.set', [], ['config.write', 'config.*.write']);

        $systemActor = new AuthenticatedActor('system', ActorType::System, scopes: ['*']);

        self::assertFalse($this->enforcer->canDiscover($systemActor, $whoamiMeta));
        self::assertFalse($this->enforcer->canDiscover($systemActor, $staticMeta));
        self::assertFalse($this->enforcer->canDiscover($systemActor, $dynamicMeta));
    }

    public function testAnonymousActorIsDenyByDefaultAndResolvesExclusivelyFromRoleAnonymous(): void
    {
        $anonymous = AuthenticatedActor::anonymous();
        $readPublishedMeta = self::operationMetadata(
            'entity.article.read_published',
            ['entity.content.article.read_published'],
            [],
        );
        $dynamicReadMeta = self::operationMetadata(
            'entity.read_published',
            [],
            ['entity.*.*.read_published'],
        );

        // 1. Denied when role_anonymous is absent
        try {
            $this->enforcer->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
            self::fail('Expected AuthorizationException when role_anonymous is absent.');
        } catch (AuthorizationException $e) {
            self::assertSame('anonymous', $e->actorId());
        }
        self::assertFalse($this->enforcer->canDiscover($anonymous, $readPublishedMeta));
        self::assertFalse($this->enforcer->canDiscover($anonymous, $dynamicReadMeta));

        // 2. Denied when role_anonymous exists with empty permissions
        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: [],
        ));
        try {
            $this->enforcer->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
            self::fail('Expected AuthorizationException when role_anonymous has empty permissions.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }
        self::assertFalse($this->enforcer->canDiscover($anonymous, $readPublishedMeta));
        self::assertFalse($this->enforcer->canDiscover($anonymous, $dynamicReadMeta));

        // 3. Shadow User record with id='anonymous' and superadmin role is NEVER inherited
        $this->roles->save(new Role('role-superadmin', 'superadmin', 'Super Admin', ['*']));
        $now = new DateTimeImmutable('2026-11-26T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            username: 'anonymous',
            email: 'anon@example.com',
            active: true,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));

        try {
            $this->enforcer->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
            self::fail('Anonymous actor must never inherit roles from a User row with id="anonymous".');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }
        self::assertFalse($this->enforcer->canDiscover($anonymous, $readPublishedMeta));

        // 4. Permitted ONLY for explicitly granted permissions on role_anonymous,
        // and even an inactive User row with id='anonymous' does not block anonymous access
        $this->users->save(new User(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            username: 'anonymous',
            email: 'anon@example.com',
            active: false,
            roleIds: ['role-superadmin'],
            createdAt: $now,
            updatedAt: $now,
        ));
        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published'],
        ));

        $this->enforcer->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
        self::assertTrue($this->enforcer->canDiscover($anonymous, $readPublishedMeta));
        self::assertTrue($this->enforcer->canDiscover($anonymous, $dynamicReadMeta));

        try {
            $this->enforcer->assertAllowed($anonymous, 'entity.article.read', ['entity.content.article.read']);
            self::fail('Expected AuthorizationException for ungranted permission.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }

        // 5. Enforcer works without UserRepositoryInterface
        $enforcerWithoutUsers = new RbacPolicyEnforcer($this->roles);
        $enforcerWithoutUsers->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
        self::assertTrue($enforcerWithoutUsers->canDiscover($anonymous, $readPublishedMeta));
    }

    public function testAnonymousActorNeverQueriesUserRepository(): void
    {
        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published'],
        ));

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

        $enforcer = new RbacPolicyEnforcer($this->roles, $spyUsers);
        $anonymous = AuthenticatedActor::anonymous();

        $enforcer->assertAllowed($anonymous, 'entity.article.read_published', ['entity.content.article.read_published']);
        self::assertTrue($enforcer->canDiscover(
            $anonymous,
            self::operationMetadata('entity.read_published', [], ['entity.*.*.read_published']),
        ));
        self::assertSame(0, $spyUsers->findByIdCalls);

        // Non-anonymous AuthenticatedActor (e.g. with extra role) still uses normal human path
        $nonAnonymousSpoof = new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID, 'role-extra'],
        );
        $enforcer->assertAllowed($nonAnonymousSpoof, 'entity.article.read_published', ['entity.content.article.read_published']);
        self::assertSame(1, $spyUsers->findByIdCalls);

        // Plain ActorInterface (not AuthenticatedActor) with id='anonymous' also uses normal human path
        $plainActor = new class implements ActorInterface {
            public function id(): string
            {
                return AuthenticatedActor::ANONYMOUS_ACTOR_ID;
            }

            public function type(): ActorType
            {
                return ActorType::Human;
            }

            public function scopes(): array
            {
                return [];
            }

            public function onBehalfOf(): ?string
            {
                return null;
            }

            public function sessionId(): ?string
            {
                return null;
            }
        };
        try {
            $enforcer->assertAllowed($plainActor, 'entity.article.read_published', ['entity.content.article.read_published']);
            self::fail('Expected AuthorizationException when plain actor has no roles in UserRepository.');
        } catch (AuthorizationException) {
            self::assertSame(2, $spyUsers->findByIdCalls);
        }
    }

    public function testCanDiscoverResolvesHumanPermissionsOncePerCallAndHandlesInactiveOrMissingUsers(): void
    {
        $this->roles->save(new Role(
            id: 'role-multi-perm',
            name: 'multi_perm',
            label: 'Multi Perm',
            permissions: ['entity.content.article.read', 'config.admin.*'],
        ));
        $this->roles->save(new Role(
            id: 'role-superadmin',
            name: 'superadmin',
            label: 'Super Admin',
            permissions: ['*'],
        ));
        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published'],
        ));

        $now = new DateTimeImmutable('2026-11-27T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User('usr-active', 'alice', 'alice@example.com', true, ['role-multi-perm'], $now, $now));
        $this->users->save(new User('usr-inactive', 'bob', 'bob@example.com', false, ['role-superadmin'], $now, $now));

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

        $spyRoles = new class ($this->roles) implements RoleRepositoryInterface {
            public int $findByIdCalls = 0;

            public function __construct(private readonly RoleRepositoryInterface $inner) {}

            public function findById(string $id): ?Role
            {
                $this->findByIdCalls++;

                return $this->inner->findById($id);
            }

            public function findByName(string $name): ?Role
            {
                return $this->inner->findByName($name);
            }

            public function save(Role $role): void
            {
                $this->inner->save($role);
            }

            public function delete(string $id): void
            {
                $this->inner->delete($id);
            }

            public function countAssignedUsers(string $roleId): int
            {
                return $this->inner->countAssignedUsers($roleId);
            }

            public function list(int $limit = 50, int $offset = 0): array
            {
                return $this->inner->list($limit, $offset);
            }
        };

        $enforcer = new RbacPolicyEnforcer($spyRoles, $spyUsers);

        $matchingDiscoveryMeta = self::operationMetadata(
            'config.set',
            ['entity.content.article.read'],
            ['config.write', 'config.*.write'],
        );
        $nonMatchingDiscoveryMeta = self::operationMetadata(
            'entity.delete',
            [],
            ['entity.*.*.delete'],
        );
        $openMeta = self::operationMetadata('auth.whoami', [], []);
        $staticRequiredMeta = self::operationMetadata('user.list', ['user.read'], []);

        // 1. Active human with >=2 role permissions where the matching discovery permission is NOT first
        $activeHuman = new AuthenticatedActor('usr-active', ActorType::Human);
        self::assertTrue($enforcer->canDiscover($activeHuman, $matchingDiscoveryMeta));
        self::assertSame(1, $spyUsers->findByIdCalls);
        self::assertSame(1, $spyRoles->findByIdCalls);

        // 2. Active human without matching discovery pattern returns false with 1 lookup each
        $spyUsers->findByIdCalls = 0;
        $spyRoles->findByIdCalls = 0;
        self::assertFalse($enforcer->canDiscover($activeHuman, $nonMatchingDiscoveryMeta));
        self::assertSame(1, $spyUsers->findByIdCalls);
        self::assertSame(1, $spyRoles->findByIdCalls);

        // 3. Inactive human returns false cleanly (no exception) with 1 user lookup and 0 role lookups
        $inactiveHuman = new AuthenticatedActor('usr-inactive', ActorType::Human, roleIds: ['role-superadmin']);
        foreach ([$openMeta, $matchingDiscoveryMeta] as $meta) {
            $spyUsers->findByIdCalls = 0;
            $spyRoles->findByIdCalls = 0;
            self::assertFalse($enforcer->canDiscover($inactiveHuman, $meta));
            self::assertSame(1, $spyUsers->findByIdCalls);
            self::assertSame(0, $spyRoles->findByIdCalls);
        }

        // 4. Missing human user returns false cleanly on discovery/required ops with 1 user lookup and 0 role lookups
        $missingHuman = new AuthenticatedActor('usr-missing', ActorType::Human);
        foreach ([$matchingDiscoveryMeta, $nonMatchingDiscoveryMeta, $staticRequiredMeta] as $meta) {
            $spyUsers->findByIdCalls = 0;
            $spyRoles->findByIdCalls = 0;
            self::assertFalse($enforcer->canDiscover($missingHuman, $meta));
            self::assertSame(1, $spyUsers->findByIdCalls);
            self::assertSame(0, $spyRoles->findByIdCalls);
        }

        // 5. Anonymous actor resolves role_anonymous at most once and never queries UserRepositoryInterface
        $spyUsers->findByIdCalls = 0;
        $spyRoles->findByIdCalls = 0;
        self::assertTrue($enforcer->canDiscover(
            AuthenticatedActor::anonymous(),
            self::operationMetadata('entity.read_published', [], ['entity.*.*.read_published']),
        ));
        self::assertSame(0, $spyUsers->findByIdCalls);
        self::assertSame(1, $spyRoles->findByIdCalls);
    }

    /**
     * @param list<string> $requiredPermissions
     * @param list<string> $discoveryPermissionPatterns
     */
    private static function operationMetadata(
        string $name,
        array $requiredPermissions,
        array $discoveryPermissionPatterns,
    ): OperationMetadata {
        return new OperationMetadata(
            name: $name,
            description: 'Test operation ' . $name,
            inputSchema: ['type' => 'object'],
            outputSchema: ['type' => 'object'],
            requiredPermissions: $requiredPermissions,
            discoveryPermissionPatterns: $discoveryPermissionPatterns,
        );
    }
}
