<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests;

use DateTimeImmutable;
use DateTimeZone;
use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Container\ContainerBuilder;
use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\ContainerException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Contract\SchemaInstallerInterface;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\Database\Schema\SchemaInstallRunner;
use PhrameCms\Routing\Contract\RouteProviderInterface;
use PhrameCms\Routing\HttpKernel;
use PhrameCms\Routing\Route;
use PhrameCms\Routing\RouteCollection;
use PhrameCms\Routing\RoutingModule;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Contract\OneTimeLoginManagerInterface;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\SessionAuthMiddleware;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\ActorLabelResolver;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\Tests\Support\SpyLoggerChannelFactory;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\Assert;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LogLevel;
use stdClass;

final class UserModuleTest extends TestCase
{
    public function testModuleMetadataAndKernelWiringReplacesCoreDevStubsAndRegistersAllOperations(): void
    {
        $connection = new InMemoryConnection();
        $userModule = new UserModule();

        self::assertSame('phrame.user', $userModule->name());
        self::assertSame(['phrame.database'], $userModule->dependencies());

        // Pass UserModule before DatabaseModule to verify topological ordering
        $kernel = new Kernel([$userModule, new DatabaseModule($connection)]);
        $kernel->boot();

        $resolvedOrder = array_map(static fn(ModuleInterface $m): string => $m->name(), $kernel->modules());
        self::assertSame(['phrame.database', 'phrame.user'], $resolvedOrder);

        $container = $kernel->container();

        self::assertInstanceOf(RbacPolicyEnforcer::class, $container->get(PolicyEnforcerInterface::class));
        self::assertInstanceOf(RbacPolicyEnforcer::class, $container->get(OperationVisibilityEnforcerInterface::class));
        self::assertSame(
            $container->get(PolicyEnforcerInterface::class),
            $container->get(OperationVisibilityEnforcerInterface::class),
        );
        self::assertInstanceOf(DatabaseAuditLogger::class, $container->get(AuditLoggerInterface::class));
        self::assertInstanceOf(DatabaseAuditLogger::class, $container->get(AuditRepositoryInterface::class));
        self::assertSame(
            $container->get(AuditLoggerInterface::class),
            $container->get(AuditRepositoryInterface::class),
        );

        self::assertInstanceOf(DatabaseUserRepository::class, $container->get(UserRepositoryInterface::class));
        self::assertInstanceOf(DatabaseRoleRepository::class, $container->get(RoleRepositoryInterface::class));
        self::assertInstanceOf(DatabaseAgentTokenRepository::class, $container->get(AgentTokenRepositoryInterface::class));
        self::assertInstanceOf(DatabaseSessionRepository::class, $container->get(SessionRepositoryInterface::class));
        self::assertInstanceOf(DatabaseOneTimeLoginTokenRepository::class, $container->get(OneTimeLoginTokenRepositoryInterface::class));
        self::assertInstanceOf(AgentTokenManager::class, $container->get(TokenAuthenticatorInterface::class));
        self::assertInstanceOf(SessionManager::class, $container->get(SessionAuthenticatorInterface::class));
        self::assertInstanceOf(OneTimeLoginManager::class, $container->get(OneTimeLoginManagerInterface::class));
        self::assertInstanceOf(ActorLabelResolver::class, $container->get(ActorLabelResolver::class));

        foreach ([
            UserSchemaInstaller::TABLE_USERS,
            UserSchemaInstaller::TABLE_ROLES,
            UserSchemaInstaller::TABLE_USER_ROLES,
            UserSchemaInstaller::TABLE_AGENT_TOKENS,
            UserSchemaInstaller::TABLE_AUDIT_LOG,
            UserSchemaInstaller::TABLE_SESSIONS,
            UserSchemaInstaller::TABLE_ONE_TIME_TOKENS,
        ] as $table) {
            self::assertTrue($connection->schema()->hasTable($table));
        }

        $registry = $container->get(OperationRegistry::class);
        self::assertInstanceOf(OperationRegistry::class, $registry);

        $expectedOperations = [
            'user.list' => [['user.read'], false, false],
            'user.create' => [['user.write'], true, true],
            'user.update' => [['user.write'], true, true],
            'user.assign_role' => [['user.admin'], true, true],
            'user.revoke_role' => [['user.admin'], true, true],
            'user.set_password' => [['user.write'], true, true],
            'role.list' => [['role.read'], false, false],
            'role.create' => [['role.admin'], true, true],
            'role.update' => [['role.admin'], true, true],
            'role.delete' => [['role.admin'], true, true],
            'agent_token.list' => [['agent_token.read'], false, false],
            'agent_token.create' => [['agent_token.write'], true, true],
            'agent_token.revoke' => [['agent_token.write'], true, true],
            'audit.list' => [['audit.read'], false, false],
            'auth.whoami' => [[], false, false],
        ];

        self::assertCount(count($expectedOperations), $registry->all());

        foreach ($expectedOperations as $name => [$permissions, $mutatesState, $supportsDryRun]) {
            self::assertTrue($registry->has($name), sprintf('Missing operation "%s".', $name));
            $meta = $registry->get($name)->metadata();
            self::assertSame($permissions, $meta->requiredPermissions);
            self::assertSame($mutatesState, $meta->mutatesState);
            self::assertSame($supportsDryRun, $meta->supportsDryRun);
        }

        // Verify OperationBus uses RbacPolicyEnforcer + DatabaseAuditLogger immediately after boot
        $bus = $container->get(OperationBus::class);
        self::assertInstanceOf(OperationBus::class, $bus);

        $unauthorized = new AuthenticatedActor('usr-guest', ActorType::Human);

        try {
            $bus->execute(new OperationRequest('user.list', [], new ExecutionContext($unauthorized, 'corr-boot-deny')));
            self::fail('Expected AuthorizationException from RbacPolicyEnforcer.');
        } catch (AuthorizationException) {
            $this->addToAssertionCount(1);
        }

        $audit = $container->get(AuditRepositoryInterface::class);
        self::assertInstanceOf(AuditRepositoryInterface::class, $audit);
        $records = $audit->recent();
        self::assertCount(1, $records);
        self::assertInstanceOf(AuditRecord::class, $records[0]);
        self::assertFalse($records[0]->success);
        self::assertSame('user.list', $records[0]->operation);
        self::assertSame('usr-guest', $records[0]->actorId);
        self::assertSame('corr-boot-deny', $records[0]->correlationId);

        // Verify auth.whoami is wired with both RoleRepositoryInterface and UserRepositoryInterface
        $roles = $container->get(RoleRepositoryInterface::class);
        $users = $container->get(UserRepositoryInterface::class);
        self::assertInstanceOf(RoleRepositoryInterface::class, $roles);
        self::assertInstanceOf(UserRepositoryInterface::class, $users);

        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $roles->save(new Role('role-reader', 'reader', 'Reader', ['user.read']));
        $users->save(new User('usr-wired', 'wired', 'wired@example.com', true, ['role-reader'], $now, $now));

        $whoamiResult = $bus->execute(new OperationRequest(
            operation: 'auth.whoami',
            input: [],
            context: new ExecutionContext(new AuthenticatedActor('usr-wired', ActorType::Human, displayName: 'Wired User'), 'corr-boot-whoami'),
        ));
        self::assertSame([
            'actor_id' => 'usr-wired',
            'actor_type' => 'human',
            'display_label' => 'Wired User',
            'on_behalf_of' => null,
            'scopes' => [],
            'roles' => ['role-reader'],
            'effective_permissions' => ['user.read'],
        ], $whoamiResult->data);
    }

    public function testRoutingIntegrationRegistersAndTagsBearerAuthMiddlewareInHttpKernel(): void
    {
        $psr17 = new Psr17Factory();
        $clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));

        $appModule = new class ($psr17, $clock) implements ModuleInterface {
            public function __construct(
                private readonly Psr17Factory $psr17,
                private readonly FixedClock $clock,
            ) {}

            public function name(): string
            {
                return 'test.http_app';
            }

            public function dependencies(): array
            {
                return [RoutingModule::NAME, UserModule::NAME];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(ClockInterface::class, fn(): ClockInterface => $this->clock);

                $provider = new class ($this->psr17) implements RouteProviderInterface {
                    public function __construct(private readonly Psr17Factory $psr17) {}

                    public function registerRoutes(RouteCollection $routes): void
                    {
                        $routes->add(new Route(
                            name: 'public.ping',
                            methods: ['GET'],
                            path: '/public',
                            handler: fn(): ResponseInterface => $this->psr17->createResponse(200)
                                ->withBody($this->psr17->createStream('pong')),
                            meta: ['public' => true],
                        ));

                        $routes->add(new Route(
                            name: 'protected.whoami',
                            methods: ['GET'],
                            path: '/whoami',
                            handler: function (ServerRequestInterface $request): ResponseInterface {
                                $actor = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
                                Assert::assertInstanceOf(AuthenticatedActor::class, $actor);

                                $payload = json_encode([
                                    'id' => $actor->id(),
                                    'type' => $actor->type()->value,
                                    'scopes' => $actor->scopes(),
                                ], JSON_THROW_ON_ERROR);

                                return $this->psr17->createResponse(200)
                                    ->withHeader('Content-Type', 'application/json')
                                    ->withBody($this->psr17->createStream($payload));
                            },
                        ));
                    }
                };

                $builder->singleton('test.routes', static fn(): RouteProviderInterface => $provider, [RouteProviderInterface::SERVICE_TAG]);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new RoutingModule(),
            new UserModule(),
            $appModule,
        ]);
        $kernel->boot();

        $container = $kernel->container();
        self::assertTrue($container->has(BearerAuthMiddleware::class));
        self::assertInstanceOf(BearerAuthMiddleware::class, $container->get(BearerAuthMiddleware::class));
        self::assertTrue($container->has(SessionAuthMiddleware::class));
        self::assertInstanceOf(SessionAuthMiddleware::class, $container->get(SessionAuthMiddleware::class));

        $httpKernel = $container->get(HttpKernel::class);
        self::assertInstanceOf(HttpKernel::class, $httpKernel);

        // Public route succeeds without Authorization header
        $publicResponse = $httpKernel->handle($psr17->createServerRequest('GET', '/public'));
        self::assertSame(200, $publicResponse->getStatusCode());
        self::assertSame('pong', (string) $publicResponse->getBody());

        // Protected route rejects missing token with 401 RFC 9457 JSON
        $unauthResponse = $httpKernel->handle($psr17->createServerRequest('GET', '/whoami'));
        self::assertSame(401, $unauthResponse->getStatusCode());
        self::assertSame('application/problem+json', $unauthResponse->getHeaderLine('Content-Type'));

        // Issue token via OperationBus and authenticate through HttpKernel
        $bus = $container->get(OperationBus::class);
        self::assertInstanceOf(OperationBus::class, $bus);

        $admin = new AuthenticatedActor('admin-1', ActorType::Human, scopes: ['agent_token.write', 'user.read']);
        $issuedResult = $bus->execute(new OperationRequest(
            operation: 'agent_token.create',
            input: ['name' => 'http-bot', 'scopes' => ['user.read']],
            context: new ExecutionContext($admin, 'corr-issue-http'),
        ));

        $plaintextToken = $issuedResult->data['plaintext_token'] ?? null;
        self::assertIsString($plaintextToken);

        $authedRequest = $psr17->createServerRequest('GET', '/whoami')
            ->withHeader('Authorization', 'Bearer ' . $plaintextToken);
        $authedResponse = $httpKernel->handle($authedRequest);

        self::assertSame(200, $authedResponse->getStatusCode());
        $decoded = json_decode((string) $authedResponse->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame('agent', $decoded['type'] ?? null);
        self::assertSame(['user.read'], $decoded['scopes'] ?? null);
    }

    public function testAutoInstallSchemaCanBeDisabledAndInvalidServiceOverridesFailFast(): void
    {
        $connection = new InMemoryConnection();
        $kernel = new Kernel([
            new DatabaseModule($connection),
            new UserModule(autoInstallSchema: false),
        ]);
        $kernel->boot();

        self::assertFalse($connection->schema()->hasTable(UserSchemaInstaller::TABLE_USERS));

        $badInstallerModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.bad_installer';
            }

            public function dependencies(): array
            {
                return [UserModule::NAME];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(UserSchemaInstaller::class, static fn(): object => new stdClass());
            }

            public function boot(ContainerInterface $container): void {}
        };

        $badInstallerKernel = new Kernel([
            new DatabaseModule('memory'),
            new UserModule(),
            $badInstallerModule,
        ]);

        try {
            $badInstallerKernel->boot();
            self::fail('Expected UserException when UserSchemaInstaller is overridden with non-installer.');
        } catch (UserException $e) {
            self::assertStringContainsString('must be an instance of', $e->getMessage());
        }

        $badConnectionModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.bad_connection';
            }

            public function dependencies(): array
            {
                return [DatabaseModule::NAME];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(ConnectionInterface::class, static fn(): object => new stdClass());
            }

            public function boot(ContainerInterface $container): void {}
        };

        $badConnectionKernel = new Kernel([
            new DatabaseModule('memory'),
            $badConnectionModule,
            new UserModule(),
        ]);

        try {
            $badConnectionKernel->boot();
            self::fail('Expected ContainerException wrapping UserException on invalid ConnectionInterface.');
        } catch (ContainerException $e) {
            self::assertInstanceOf(UserException::class, $e->getPrevious());
            self::assertStringContainsString('must be an instance of', $e->getPrevious()->getMessage());
        }
    }

    public function testUserSchemaInstallerIsDiscoveredBySchemaInstallRunnerWithPriority100(): void
    {
        $connection = new InMemoryConnection();

        $makeStubInstaller = static fn(string $name, string $table): SchemaInstallerInterface => new class ($name, $table) implements SchemaInstallerInterface {
            private bool $installed = false;

            public function __construct(
                private readonly string $name,
                private readonly string $table,
            ) {}

            public function name(): string
            {
                return $this->name;
            }

            public function tables(): array
            {
                return [$this->table];
            }

            public function isInstalled(): bool
            {
                return $this->installed;
            }

            public function install(): void
            {
                $this->installed = true;
            }
        };

        $downstreamModule = new class ($makeStubInstaller) implements ModuleInterface {
            /**
             * @param callable(string, string): SchemaInstallerInterface $factory
             */
            public function __construct(private readonly mixed $factory) {}

            public function name(): string
            {
                return 'test.downstream_schema';
            }

            public function dependencies(): array
            {
                return [UserModule::NAME];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $factory = $this->factory;

                $builder->singleton(
                    'test.installer.priority_101',
                    static fn(): SchemaInstallerInterface => $factory('test.priority_101', 'test_p101'),
                );
                $builder->tag('test.installer.priority_101', SchemaInstallerInterface::SERVICE_TAG, priority: 101);

                $builder->singleton(
                    'test.installer.priority_100',
                    static fn(): SchemaInstallerInterface => $factory('test.priority_100', 'test_p100'),
                );
                $builder->tag('test.installer.priority_100', SchemaInstallerInterface::SERVICE_TAG, priority: 100);

                $builder->singleton(
                    'test.installer.downstream',
                    static fn(): SchemaInstallerInterface => $factory('test.downstream', 'test_downstream'),
                );
                $builder->tag('test.installer.downstream', SchemaInstallerInterface::SERVICE_TAG, priority: 0);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new DatabaseModule($connection),
            new UserModule(autoInstallSchema: false),
            $downstreamModule,
        ]);
        $kernel->boot();

        $runner = $kernel->container()->get(SchemaInstallRunner::class);
        self::assertInstanceOf(SchemaInstallRunner::class, $runner);

        $expectedRelativeOrder = ['test.priority_101', UserModule::NAME, 'test.priority_100', 'test.downstream'];

        $statusBefore = $runner->status();
        self::assertSame(
            $expectedRelativeOrder,
            array_values(array_intersect(array_keys($statusBefore), $expectedRelativeOrder)),
        );
        self::assertFalse($statusBefore[UserModule::NAME]['installed']);

        $report1 = $runner->installAll();
        $report2 = $runner->installAll();

        self::assertSame(
            $expectedRelativeOrder,
            array_values(array_intersect($report1->installers, $expectedRelativeOrder)),
        );
        self::assertSame([
            UserSchemaInstaller::TABLE_USERS,
            UserSchemaInstaller::TABLE_ROLES,
            UserSchemaInstaller::TABLE_USER_ROLES,
            UserSchemaInstaller::TABLE_AGENT_TOKENS,
            UserSchemaInstaller::TABLE_AUDIT_LOG,
            UserSchemaInstaller::TABLE_SESSIONS,
            UserSchemaInstaller::TABLE_ONE_TIME_TOKENS,
        ], $report1->tablesByInstaller[UserModule::NAME]);
        self::assertSame($report1->toArray(), $report2->toArray());

        $statusAfter = $runner->status();
        self::assertTrue($statusAfter[UserModule::NAME]['installed']);
    }

    public function testLoggerChannelFactoryWiringIntoAuthServicesAndOptionalFallback(): void
    {
        $spyFactory = new SpyLoggerChannelFactory();
        $clock = new FixedClock(new DateTimeImmutable('2026-12-13T12:00:00+00:00', new DateTimeZone('UTC')));

        $loggingOverrideModule = new class ($spyFactory, $clock) implements ModuleInterface {
            public function __construct(
                private readonly SpyLoggerChannelFactory $factory,
                private readonly FixedClock $clock,
            ) {}

            public function name(): string
            {
                return 'test.logging_override';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(ClockInterface::class, fn(): ClockInterface => $this->clock);
                $builder->singleton(LoggerChannelFactoryInterface::class, fn(): LoggerChannelFactoryInterface => $this->factory);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new DatabaseModule('memory'),
            $loggingOverrideModule,
            new UserModule(),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $sessionManager = $container->get(SessionManager::class);
        $tokenManager = $container->get(AgentTokenManager::class);
        $oneTimeManager = $container->get(OneTimeLoginManager::class);
        $users = $container->get(UserRepositoryInterface::class);

        self::assertInstanceOf(SessionManager::class, $sessionManager);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);
        self::assertInstanceOf(OneTimeLoginManager::class, $oneTimeManager);
        self::assertInstanceOf(UserRepositoryInterface::class, $users);

        $now = $clock->now();
        $users->save(new User('usr-wired-log', 'alice', 'alice@example.com', true, [], $now, $now));

        // SessionManager emits notice on 'user' channel via container-wired factory
        try {
            $sessionManager->loginWithPassword('alice', 'wrong-passphrase');
            self::fail('Expected AuthenticationException from SessionManager.');
        } catch (AuthenticationException) {
            $this->addToAssertionCount(1);
        }

        // AgentTokenManager emits warning on 'user' channel via container-wired factory
        try {
            $tokenManager->authenticate('phm_agent_' . str_repeat('a', 64));
            self::fail('Expected AuthenticationException from AgentTokenManager.');
        } catch (AuthenticationException) {
            $this->addToAssertionCount(1);
        }

        // OneTimeLoginManager emits info on redemption via container-wired factory
        $issued = $oneTimeManager->issue('usr-wired-log');
        $oneTimeManager->redeem($issued->plaintextToken);

        $records = $spyFactory->records();
        self::assertCount(3, $records);
        self::assertSame(['user', LogLevel::NOTICE], [$records[0]['channel'], $records[0]['level']]);
        self::assertSame(['user', LogLevel::WARNING], [$records[1]['channel'], $records[1]['level']]);
        self::assertSame(['user', LogLevel::INFO], [$records[2]['channel'], $records[2]['level']]);

        // Standalone container without LoggerChannelFactoryInterface gracefully passes null
        $builder = new ContainerBuilder();
        $builder->singleton(ConnectionInterface::class, static fn(): ConnectionInterface => new InMemoryConnection());
        $builder->singleton(ClockInterface::class, static fn(): ClockInterface => $clock);
        (new UserModule(autoInstallSchema: false))->register($builder);
        $minimalContainer = $builder->build();

        self::assertInstanceOf(AgentTokenManager::class, $minimalContainer->get(AgentTokenManager::class));
        self::assertInstanceOf(SessionManager::class, $minimalContainer->get(SessionManager::class));
        self::assertInstanceOf(OneTimeLoginManager::class, $minimalContainer->get(OneTimeLoginManager::class));

        // Invalid LoggerChannelFactoryInterface override fails fast with UserException
        $badLoggerModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.bad_logger';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(LoggerChannelFactoryInterface::class, static fn(): object => new stdClass());
            }

            public function boot(ContainerInterface $container): void {}
        };

        $badKernel = new Kernel([
            new DatabaseModule('memory'),
            $badLoggerModule,
            new UserModule(autoInstallSchema: false),
        ]);
        $badKernel->boot();

        try {
            $badKernel->container()->get(SessionManager::class);
            self::fail('Expected ContainerException wrapping UserException on invalid LoggerChannelFactoryInterface.');
        } catch (ContainerException $e) {
            self::assertInstanceOf(UserException::class, $e->getPrevious());
            self::assertStringContainsString('must be an instance of', $e->getPrevious()->getMessage());
        }
    }
}
