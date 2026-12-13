<?php

declare(strict_types=1);

namespace PhrameCms\User;

use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Contract\SchemaInstallerInterface;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Routing\HttpKernel;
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
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\SessionAuthMiddleware;
use PhrameCms\User\Operation\AgentTokenCreateOperation;
use PhrameCms\User\Operation\AgentTokenListOperation;
use PhrameCms\User\Operation\AgentTokenRevokeOperation;
use PhrameCms\User\Operation\AuditListOperation;
use PhrameCms\User\Operation\AuthWhoamiOperation;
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
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\ActorLabelResolver;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PhrameCms\User\Security\SessionManager;
use Psr\Clock\ClockInterface;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;

final readonly class UserModule implements ModuleInterface
{
    public const string NAME = 'phrame.user';

    public function __construct(
        private bool $autoInstallSchema = true,
    ) {}

    public function name(): string
    {
        return self::NAME;
    }

    /**
     * @return list<string>
     */
    public function dependencies(): array
    {
        return [DatabaseModule::NAME];
    }

    public function register(ContainerBuilderInterface $builder): void
    {
        $builder->singleton(
            UserSchemaInstaller::class,
            static fn(ContainerInterface $container): UserSchemaInstaller => new UserSchemaInstaller(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->tag(UserSchemaInstaller::class, SchemaInstallerInterface::SERVICE_TAG, priority: 100);

        $builder->singleton(
            DatabaseUserRepository::class,
            static fn(ContainerInterface $container): DatabaseUserRepository => new DatabaseUserRepository(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(UserRepositoryInterface::class, DatabaseUserRepository::class);

        $builder->singleton(
            DatabaseRoleRepository::class,
            static fn(ContainerInterface $container): DatabaseRoleRepository => new DatabaseRoleRepository(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(RoleRepositoryInterface::class, DatabaseRoleRepository::class);

        $builder->singleton(
            DatabaseAgentTokenRepository::class,
            static fn(ContainerInterface $container): DatabaseAgentTokenRepository => new DatabaseAgentTokenRepository(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(AgentTokenRepositoryInterface::class, DatabaseAgentTokenRepository::class);

        $builder->singleton(
            DatabaseSessionRepository::class,
            static fn(ContainerInterface $container): DatabaseSessionRepository => new DatabaseSessionRepository(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(SessionRepositoryInterface::class, DatabaseSessionRepository::class);

        $builder->singleton(
            DatabaseOneTimeLoginTokenRepository::class,
            static fn(ContainerInterface $container): DatabaseOneTimeLoginTokenRepository => new DatabaseOneTimeLoginTokenRepository(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(OneTimeLoginTokenRepositoryInterface::class, DatabaseOneTimeLoginTokenRepository::class);

        $builder->singleton(
            DatabaseAuditLogger::class,
            static fn(ContainerInterface $container): DatabaseAuditLogger => new DatabaseAuditLogger(
                self::resolveTypedService($container, ConnectionInterface::class),
            ),
        );
        $builder->alias(AuditRepositoryInterface::class, DatabaseAuditLogger::class);
        $builder->alias(AuditLoggerInterface::class, DatabaseAuditLogger::class);

        $builder->singleton(
            RbacPolicyEnforcer::class,
            static fn(ContainerInterface $container): RbacPolicyEnforcer => new RbacPolicyEnforcer(
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
        );
        $builder->alias(PolicyEnforcerInterface::class, RbacPolicyEnforcer::class);
        $builder->alias(OperationVisibilityEnforcerInterface::class, RbacPolicyEnforcer::class);

        $builder->singleton(
            AgentTokenManager::class,
            static fn(ContainerInterface $container): AgentTokenManager => new AgentTokenManager(
                tokens: self::resolveTypedService($container, AgentTokenRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
                loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
            ),
        );
        $builder->alias(TokenAuthenticatorInterface::class, AgentTokenManager::class);

        $builder->singleton(
            SessionManager::class,
            static fn(ContainerInterface $container): SessionManager => new SessionManager(
                sessions: self::resolveTypedService($container, SessionRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
                loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
            ),
        );
        $builder->alias(SessionAuthenticatorInterface::class, SessionManager::class);

        $builder->singleton(
            OneTimeLoginManager::class,
            static fn(ContainerInterface $container): OneTimeLoginManager => new OneTimeLoginManager(
                tokens: self::resolveTypedService($container, OneTimeLoginTokenRepositoryInterface::class),
                sessions: self::resolveTypedService($container, SessionRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
                auditLogger: self::resolveTypedService($container, AuditLoggerInterface::class),
                loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
            ),
        );
        $builder->alias(OneTimeLoginManagerInterface::class, OneTimeLoginManager::class);

        $builder->singleton(
            ActorLabelResolver::class,
            static fn(ContainerInterface $container): ActorLabelResolver => new ActorLabelResolver(
                userRepository: self::resolveTypedService($container, UserRepositoryInterface::class),
                agentTokenRepository: self::resolveTypedService($container, AgentTokenRepositoryInterface::class),
            ),
        );

        if (class_exists(HttpKernel::class)) {
            $builder->singleton(
                BearerAuthMiddleware::class,
                static fn(ContainerInterface $container): BearerAuthMiddleware => new BearerAuthMiddleware(
                    authenticator: self::resolveTypedService($container, TokenAuthenticatorInterface::class),
                    responseFactory: self::resolveTypedService($container, ResponseFactoryInterface::class),
                    streamFactory: self::resolveTypedService($container, StreamFactoryInterface::class),
                ),
            );
            $builder->tag(BearerAuthMiddleware::class, HttpKernel::MIDDLEWARE_TAG, priority: 100);

            $builder->singleton(
                SessionAuthMiddleware::class,
                static fn(ContainerInterface $container): SessionAuthMiddleware => new SessionAuthMiddleware(
                    authenticator: self::resolveTypedService($container, SessionAuthenticatorInterface::class),
                    responseFactory: self::resolveTypedService($container, ResponseFactoryInterface::class),
                    streamFactory: self::resolveTypedService($container, StreamFactoryInterface::class),
                ),
            );
        }

        $builder->singleton(
            UserListOperation::class,
            static fn(ContainerInterface $container): UserListOperation => new UserListOperation(
                self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            UserCreateOperation::class,
            static fn(ContainerInterface $container): UserCreateOperation => new UserCreateOperation(
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            UserUpdateOperation::class,
            static fn(ContainerInterface $container): UserUpdateOperation => new UserUpdateOperation(
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                sessions: self::resolveTypedService($container, SessionRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
                oneTimeTokens: self::resolveTypedService($container, OneTimeLoginTokenRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            UserAssignRoleOperation::class,
            static fn(ContainerInterface $container): UserAssignRoleOperation => new UserAssignRoleOperation(
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            UserRevokeRoleOperation::class,
            static fn(ContainerInterface $container): UserRevokeRoleOperation => new UserRevokeRoleOperation(
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            UserSetPasswordOperation::class,
            static fn(ContainerInterface $container): UserSetPasswordOperation => new UserSetPasswordOperation(
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                sessions: self::resolveTypedService($container, SessionRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
                oneTimeTokens: self::resolveTypedService($container, OneTimeLoginTokenRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            RoleListOperation::class,
            static fn(ContainerInterface $container): RoleListOperation => new RoleListOperation(
                self::resolveTypedService($container, RoleRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            RoleCreateOperation::class,
            static fn(ContainerInterface $container): RoleCreateOperation => new RoleCreateOperation(
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            RoleUpdateOperation::class,
            static fn(ContainerInterface $container): RoleUpdateOperation => new RoleUpdateOperation(
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            RoleDeleteOperation::class,
            static fn(ContainerInterface $container): RoleDeleteOperation => new RoleDeleteOperation(
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            AgentTokenListOperation::class,
            static fn(ContainerInterface $container): AgentTokenListOperation => new AgentTokenListOperation(
                self::resolveTypedService($container, AgentTokenRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            AgentTokenCreateOperation::class,
            static fn(ContainerInterface $container): AgentTokenCreateOperation => new AgentTokenCreateOperation(
                tokenManager: self::resolveTypedService($container, AgentTokenManager::class),
                tokens: self::resolveTypedService($container, AgentTokenRepositoryInterface::class),
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            AgentTokenRevokeOperation::class,
            static fn(ContainerInterface $container): AgentTokenRevokeOperation => new AgentTokenRevokeOperation(
                tokenManager: self::resolveTypedService($container, AgentTokenManager::class),
                tokens: self::resolveTypedService($container, AgentTokenRepositoryInterface::class),
                clock: self::resolveTypedService($container, ClockInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            AuditListOperation::class,
            static fn(ContainerInterface $container): AuditListOperation => new AuditListOperation(
                self::resolveTypedService($container, AuditRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );

        $builder->singleton(
            AuthWhoamiOperation::class,
            static fn(ContainerInterface $container): AuthWhoamiOperation => new AuthWhoamiOperation(
                roles: self::resolveTypedService($container, RoleRepositoryInterface::class),
                users: self::resolveTypedService($container, UserRepositoryInterface::class),
            ),
            [OperationRegistry::OPERATION_TAG],
        );
    }

    public function boot(ContainerInterface $container): void
    {
        if (!$this->autoInstallSchema) {
            return;
        }

        self::resolveTypedService($container, UserSchemaInstaller::class)->install();
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T|null
     */
    private static function resolveOptionalTypedService(ContainerInterface $container, string $type): ?object
    {
        if (!$container->has($type)) {
            return null;
        }

        return self::resolveTypedService($container, $type);
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T
     */
    private static function resolveTypedService(ContainerInterface $container, string $type): object
    {
        $service = $container->get($type);

        if (!$service instanceof $type) {
            throw new UserException(sprintf(
                'Service "%s" must be an instance of %s, got %s.',
                $type,
                $type,
                get_debug_type($service),
            ));
        }

        return $service;
    }
}
