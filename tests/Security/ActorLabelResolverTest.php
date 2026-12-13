<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\User;
use PhrameCms\User\Security\ActorLabelResolver;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;

final class ActorLabelResolverTest extends TestCase
{
    public function testResolvesHumanUserAndAgentTokenWithPerRequestCaching(): void
    {
        $now = new DateTimeImmutable('2026-11-25T10:00:00Z', new DateTimeZone('UTC'));

        /** @var array<string, int> $userCalls */
        $userCalls = [];
        $userRepo = $this->createSpyUserRepository([
            new User(
                id: 'usr_admin',
                username: 'admin',
                email: 'admin@example.test',
                active: true,
                roleIds: ['role_admin'],
                createdAt: $now,
                updatedAt: $now,
            ),
            new User(
                id: 'legacy_editor',
                username: 'jane.editor',
                email: 'jane@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
            new User(
                id: 'fallback_user',
                username: 'fallback.user',
                email: 'fallback@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
        ], $userCalls);

        /** @var array<string, int> $tokenCalls */
        $tokenCalls = [];
        $tokenRepo = $this->createSpyAgentTokenRepository([
            new AgentToken(
                id: 'tok_dev_agent',
                name: 'dev-agent',
                tokenPrefix: 'phm_agent_1234',
                scopes: ['schema.read'],
                onBehalfOf: 'usr_admin',
                expiresAt: null,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $now,
            ),
            new AgentToken(
                id: 'legacy_bot',
                name: 'legacy-bot-label',
                tokenPrefix: 'phm_agent_5678',
                scopes: ['schema.read'],
                onBehalfOf: 'usr_admin',
                expiresAt: null,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $now,
            ),
            new AgentToken(
                id: 'fallback_bot',
                name: 'fallback-bot-label',
                tokenPrefix: 'phm_agent_9012',
                scopes: ['schema.read'],
                onBehalfOf: 'usr_admin',
                expiresAt: null,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $now,
            ),
        ], $tokenCalls);

        $resolver = new ActorLabelResolver($userRepo, $tokenRepo);

        // 1. Human user lookup via usr_ prefix (50 repeated calls -> only 1 DB lookup, 0 token lookups)
        for ($i = 0; $i < 50; ++$i) {
            self::assertSame('admin', $resolver->resolve('usr_admin'));
        }
        self::assertSame(1, $userCalls['usr_admin'] ?? 0);
        self::assertSame(0, $tokenCalls['usr_admin'] ?? 0);

        // 2. Agent token lookup via tok_ prefix (50 repeated calls -> only 1 DB lookup, 0 user lookups)
        for ($i = 0; $i < 50; ++$i) {
            self::assertSame('dev-agent', $resolver->resolve('tok_dev_agent'));
        }
        self::assertSame(1, $tokenCalls['tok_dev_agent'] ?? 0);
        self::assertSame(0, $userCalls['tok_dev_agent'] ?? 0);

        // 3. Explicit actor types route directly to the corresponding repository (hit & miss)
        self::assertSame('jane.editor', $resolver->resolve('legacy_editor', ActorType::Human->value));
        self::assertSame(1, $userCalls['legacy_editor'] ?? 0);
        self::assertSame(0, $tokenCalls['legacy_editor'] ?? 0);

        self::assertSame('missing_human', $resolver->resolve('missing_human', ActorType::Human->value));
        self::assertSame(1, $userCalls['missing_human'] ?? 0);
        self::assertSame(0, $tokenCalls['missing_human'] ?? 0);

        self::assertSame('legacy-bot-label', $resolver->resolve('legacy_bot', ActorType::Agent->value));
        self::assertSame(0, $userCalls['legacy_bot'] ?? 0);
        self::assertSame(1, $tokenCalls['legacy_bot'] ?? 0);

        self::assertSame('missing_agent', $resolver->resolve('missing_agent', ActorType::Agent->value));
        self::assertSame(0, $userCalls['missing_agent'] ?? 0);
        self::assertSame(1, $tokenCalls['missing_agent'] ?? 0);

        // 4. System actor never hits either repository (by type or by ID)
        self::assertSame('system', $resolver->resolve('system', ActorType::System->value));
        self::assertSame(0, $userCalls['system'] ?? 0);
        self::assertSame(0, $tokenCalls['system'] ?? 0);

        self::assertSame('cron_runner', $resolver->resolve('cron_runner', ActorType::System->value));
        self::assertSame(0, $userCalls['cron_runner'] ?? 0);
        self::assertSame(0, $tokenCalls['cron_runner'] ?? 0);

        // 5. Deleted / unknown prefixed IDs skip the opposite repository and cache fallback
        for ($i = 0; $i < 10; ++$i) {
            self::assertSame('usr_deleted_404', $resolver->resolve('usr_deleted_404'));
            self::assertSame('tok_deleted_404', $resolver->resolve('tok_deleted_404'));
        }
        self::assertSame(1, $userCalls['usr_deleted_404'] ?? 0);
        self::assertSame(0, $tokenCalls['usr_deleted_404'] ?? 0);
        self::assertSame(0, $userCalls['tok_deleted_404'] ?? 0);
        self::assertSame(1, $tokenCalls['tok_deleted_404'] ?? 0);

        // 6. Untyped non-prefixed IDs check user repository first, then agent token repository, then fallback
        self::assertSame('fallback.user', $resolver->resolve('fallback_user'));
        self::assertSame(1, $userCalls['fallback_user'] ?? 0);
        self::assertSame(0, $tokenCalls['fallback_user'] ?? 0);

        self::assertSame('fallback-bot-label', $resolver->resolve('fallback_bot'));
        self::assertSame(1, $userCalls['fallback_bot'] ?? 0);
        self::assertSame(1, $tokenCalls['fallback_bot'] ?? 0);

        for ($i = 0; $i < 2; ++$i) {
            self::assertSame('mystery_actor', $resolver->resolve('mystery_actor'));
        }
        self::assertSame(1, $userCalls['mystery_actor'] ?? 0);
        self::assertSame(1, $tokenCalls['mystery_actor'] ?? 0);

        // 7. Empty / whitespace / nullable handling
        self::assertSame('', $resolver->resolve(''));
        self::assertSame('', $resolver->resolve('   '));
        self::assertNull($resolver->resolveNullable(null));
        self::assertNull($resolver->resolveNullable(''));
        self::assertNull($resolver->resolveNullable('   '));
        self::assertSame('admin', $resolver->resolveNullable(' usr_admin '));

        // 8. clear() invalidates cache so next lookup hits repository again; untyped 'system' still skips both repos
        $resolver->clear();
        self::assertSame('admin', $resolver->resolve(' usr_admin '));
        self::assertSame(2, $userCalls['usr_admin'] ?? 0);
        self::assertSame('system', $resolver->resolve('system'));
        self::assertSame(0, $userCalls['system'] ?? 0);
        self::assertSame(0, $tokenCalls['system'] ?? 0);
    }

    public function testPreloadHelpersAvoidRepositoryQueriesAndIgnoreBlankEntries(): void
    {
        $now = new DateTimeImmutable('2026-11-25T10:00:00Z', new DateTimeZone('UTC'));
        /** @var array<string, int> $userCalls */
        $userCalls = [];
        /** @var array<string, int> $tokenCalls */
        $tokenCalls = [];
        $userRepo = $this->createSpyUserRepository([
            new User(
                id: 'usr_empty_val',
                username: 'real_from_repo',
                email: 'emptyval@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
        ], $userCalls);
        $tokenRepo = $this->createSpyAgentTokenRepository([], $tokenCalls);

        $resolver = new ActorLabelResolver($userRepo, $tokenRepo);

        $resolver->preload([
            ' usr_preloaded ' => ' preloaded_user ',
            '' => 'ignored_empty_key',
            '   ' => 'ignored_blank_key',
            'usr_empty_val' => '   ',
        ]);
        $resolver->preloadUsers([
            new User(
                id: 'usr_alice',
                username: 'alice',
                email: 'alice@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
        ]);
        $resolver->preloadAgentTokens([
            new AgentToken(
                id: 'tok_writer',
                name: 'writer-bot',
                tokenPrefix: 'phm_agent_9999',
                scopes: ['schema.read'],
                onBehalfOf: 'usr_alice',
                expiresAt: null,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $now,
            ),
        ]);

        self::assertSame('preloaded_user', $resolver->resolve('usr_preloaded'));
        self::assertSame('alice', $resolver->resolve('usr_alice'));
        self::assertSame('writer-bot', $resolver->resolve('tok_writer'));
        self::assertSame('', $resolver->resolve(''));
        self::assertSame([], $userCalls);
        self::assertSame([], $tokenCalls);

        // Blank preloaded label was ignored, so lookup falls through to the repository
        self::assertSame('real_from_repo', $resolver->resolve('usr_empty_val'));
        self::assertSame(['usr_empty_val' => 1], $userCalls);
    }

    public function testResolveActorPrefersDisplayableInterfaceAndFallsBackCleanly(): void
    {
        $now = new DateTimeImmutable('2026-11-25T10:00:00Z', new DateTimeZone('UTC'));
        /** @var array<string, int> $userCalls */
        $userCalls = [];
        $userRepo = $this->createSpyUserRepository([
            new User(
                id: 'usr_admin',
                username: 'admin',
                email: 'admin@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
            new User(
                id: 'usr_plain',
                username: 'plain_actor',
                email: 'plain@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
            new User(
                id: 'usr_blank_label',
                username: 'recovered_label',
                email: 'blank@example.test',
                active: true,
                roleIds: [],
                createdAt: $now,
                updatedAt: $now,
            ),
        ], $userCalls);

        $resolver = new ActorLabelResolver($userRepo, null);

        // Displayable actor with explicit displayName skips repository lookup, trims label/ID, and warms cache
        $displayableActor = new AuthenticatedActor(
            id: ' usr_admin ',
            type: ActorType::Human,
            displayName: '  Admin Display  ',
        );
        self::assertSame('Admin Display', $resolver->resolveActor($displayableActor));
        self::assertSame('Admin Display', $resolver->resolve('usr_admin'));
        self::assertSame([], $userCalls);

        // AuthenticatedActor without displayName (displayLabel() === id()) falls back to repository lookup
        $resolver->clear();
        $unnamedActor = new AuthenticatedActor(
            id: 'usr_admin',
            type: ActorType::Human,
        );
        self::assertSame('admin', $resolver->resolveActor($unnamedActor));
        self::assertSame(['usr_admin' => 1], $userCalls);

        // DisplayableInterface actor returning whitespace label falls back to repository lookup
        $blankDisplayableActor = new class implements ActorInterface, DisplayableInterface {
            public function id(): string
            {
                return 'usr_blank_label';
            }

            public function type(): ActorType
            {
                return ActorType::Human;
            }

            /** @return list<string> */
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

            /** @return list<string> */
            public function roleIds(): array
            {
                return [];
            }

            public function displayLabel(): string
            {
                return '   ';
            }
        };
        self::assertSame('recovered_label', $resolver->resolveActor($blankDisplayableActor));
        self::assertSame(['usr_admin' => 1, 'usr_blank_label' => 1], $userCalls);

        // Non-DisplayableInterface custom ActorInterface falls back to repository lookup
        $customActor = new class implements ActorInterface {
            public function id(): string
            {
                return 'usr_plain';
            }

            public function type(): ActorType
            {
                return ActorType::Human;
            }

            /** @return list<string> */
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

            /** @return list<string> */
            public function roleIds(): array
            {
                return [];
            }
        };
        self::assertSame('plain_actor', $resolver->resolveActor($customActor));
        self::assertSame(['usr_admin' => 1, 'usr_blank_label' => 1, 'usr_plain' => 1], $userCalls);
    }

    public function testFallsBackToRawIdWhenRepositoriesAreUnavailable(): void
    {
        $resolver = new ActorLabelResolver();

        self::assertSame('usr_123', $resolver->resolve('usr_123'));
        self::assertSame('tok_456', $resolver->resolve('tok_456'));
        self::assertSame('system', $resolver->resolve('system', ActorType::System->value));
        self::assertSame('custom_789', $resolver->resolve('custom_789'));
    }

    public function testUserModuleRegistersSingletonWiredWithBothRepositories(): void
    {
        $connection = new InMemoryConnection();
        $kernel = new Kernel([
            new DatabaseModule($connection),
            new UserModule(),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        self::assertTrue($container->has(ActorLabelResolver::class));

        $resolver = $container->get(ActorLabelResolver::class);
        self::assertInstanceOf(ActorLabelResolver::class, $resolver);
        self::assertSame($resolver, $container->get(ActorLabelResolver::class));

        $users = $container->get(UserRepositoryInterface::class);
        $tokens = $container->get(AgentTokenRepositoryInterface::class);
        self::assertInstanceOf(UserRepositoryInterface::class, $users);
        self::assertInstanceOf(AgentTokenRepositoryInterface::class, $tokens);

        $now = new DateTimeImmutable('2026-11-25T10:00:00Z', new DateTimeZone('UTC'));
        $users->save(new User(
            id: 'usr_container',
            username: 'container.user',
            email: 'container@example.test',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));
        $tokens->save(new AgentToken(
            id: 'tok_container',
            name: 'container-bot',
            tokenPrefix: 'phm_agent_cont',
            scopes: ['user.read'],
            onBehalfOf: 'usr_container',
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $now,
            tokenHash: hash('sha256', 'container-test-token'),
        ));

        self::assertSame('container.user', $resolver->resolve('usr_container'));
        self::assertSame('container-bot', $resolver->resolve('tok_container'));
    }

    public function testCacheKeysAreScopedByActorTypeToPreventCrossTypeCollisions(): void
    {
        $now = new DateTimeImmutable('2026-12-11T10:00:00Z', new DateTimeZone('UTC'));
        /** @var array<string, int> $userCalls */
        $userCalls = [];
        /** @var array<string, int> $tokenCalls */
        $tokenCalls = [];

        $sharedUser = new User('shared_id', 'alice.human', 'alice@example.test', true, [], $now, $now);
        $sharedToken = new AgentToken('shared_id', 'bot.agent', 'phm_agent_sh', ['user.read'], null, null, null, null, $now);

        $resolver = new ActorLabelResolver(
            $this->createSpyUserRepository([$sharedUser], $userCalls),
            $this->createSpyAgentTokenRepository([$sharedToken], $tokenCalls),
        );

        // Resolving human, agent, and system with the exact same ID must not collide in cache
        self::assertSame('alice.human', $resolver->resolve('shared_id', ActorType::Human->value));
        self::assertSame('bot.agent', $resolver->resolve('shared_id', ActorType::Agent->value));
        self::assertSame('shared_id', $resolver->resolve('shared_id', ActorType::System->value));
        self::assertSame(['shared_id' => 1], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // Preloading a user must not pollute an explicit agent lookup for the same ID
        $resolver->clear();
        $resolver->preloadUsers([$sharedUser]);
        self::assertSame('alice.human', $resolver->resolve('shared_id', ActorType::Human->value));
        self::assertSame('bot.agent', $resolver->resolve('shared_id', ActorType::Agent->value));
        self::assertSame(['shared_id' => 1], $userCalls);
        self::assertSame(['shared_id' => 2], $tokenCalls);
    }

    public function testTypedPreloadHitsTypedAndUntypedLookupsAndNormalizesBlankActorType(): void
    {
        $now = new DateTimeImmutable('2026-12-13T10:00:00Z', new DateTimeZone('UTC'));
        /** @var array<string, int> $userCalls */
        $userCalls = [];
        /** @var array<string, int> $tokenCalls */
        $tokenCalls = [];

        $resolver = new ActorLabelResolver(
            $this->createSpyUserRepository([
                new User('usr_alice', 'repo.alice', 'alice@example.test', true, [], $now, $now),
                new User('shared_id', 'repo.shared.human', 'shared@example.test', true, [], $now, $now),
                new User('legacy_human', 'repo.legacy.human', 'legacy@example.test', true, [], $now, $now),
                new User('untyped_only', 'repo.untyped.user', 'untyped@example.test', true, [], $now, $now),
                new User('untyped_blank', 'repo.untyped.blank', 'blank@example.test', true, [], $now, $now),
            ], $userCalls),
            $this->createSpyAgentTokenRepository([
                new AgentToken('tok_bot', 'repo.bot', 'phm_agent_11', ['user.read'], null, null, null, null, $now),
                new AgentToken('shared_id', 'repo.shared.agent', 'phm_agent_22', ['user.read'], null, null, null, null, $now),
                new AgentToken('legacy_agent', 'repo.legacy.agent', 'phm_agent_33', ['user.read'], null, null, null, null, $now),
            ], $tokenCalls),
        );

        // 1. Typed Human preload serves typed lookups, untyped lookups via findTypedCachedLabel(), and isolates Agent
        $resolver->preload([
            'usr_alice' => 'alice.preloaded',
            'shared_id' => 'shared.human.preloaded',
            'legacy_human' => 'legacy.human.preloaded',
        ], ActorType::Human->value);

        self::assertSame('alice.preloaded', $resolver->resolve('usr_alice', ActorType::Human->value));
        self::assertSame('alice.preloaded', $resolver->resolve('usr_alice'));
        self::assertSame('legacy.human.preloaded', $resolver->resolve('legacy_human'));
        self::assertSame('shared.human.preloaded', $resolver->resolve('shared_id', ActorType::Human->value));
        self::assertSame([], $userCalls);
        self::assertSame([], $tokenCalls);

        // Explicit agent lookup for colliding ID must bypass the human preload and hit the token repo
        self::assertSame('repo.shared.agent', $resolver->resolve('shared_id', ActorType::Agent->value));
        self::assertSame([], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // 2. Typed Agent preload serves typed lookups, untyped lookups via findTypedCachedLabel(), and isolates Human
        $resolver->clear();
        $resolver->preload([
            'tok_bot' => 'bot.preloaded',
            'shared_id' => 'shared.agent.preloaded',
            'legacy_agent' => 'legacy.agent.preloaded',
        ], ActorType::Agent->value);

        self::assertSame('bot.preloaded', $resolver->resolve('tok_bot', ActorType::Agent->value));
        self::assertSame('bot.preloaded', $resolver->resolve('tok_bot'));
        self::assertSame('legacy.agent.preloaded', $resolver->resolve('legacy_agent'));
        self::assertSame('shared.agent.preloaded', $resolver->resolve('shared_id', ActorType::Agent->value));
        self::assertSame([], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // Explicit human lookup for colliding ID must bypass the agent preload and hit the user repo
        self::assertSame('repo.shared.human', $resolver->resolve('shared_id', ActorType::Human->value));
        self::assertSame(['shared_id' => 1], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // 3. Coexisting Human and Agent preloads for the exact same ID remain isolated
        $resolver->clear();
        $resolver->preload(['shared_id' => 'human.label'], ActorType::Human->value);
        $resolver->preload(['shared_id' => 'agent.label'], ActorType::Agent->value);

        self::assertSame('human.label', $resolver->resolve('shared_id', ActorType::Human->value));
        self::assertSame('agent.label', $resolver->resolve('shared_id', ActorType::Agent->value));
        self::assertSame('human.label', $resolver->resolve('shared_id'));
        self::assertSame(['shared_id' => 1], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // 4. Actor type normalization: padded strings trim to typed keys; empty/whitespace strings map to untyped null
        $resolver->clear();
        $resolver->preload(['usr_alice' => 'padded.human'], '  ' . ActorType::Human->value . '  ');
        self::assertSame('padded.human', $resolver->resolve('usr_alice', ActorType::Human->value));
        self::assertSame('padded.human', $resolver->resolve('usr_alice', ' ' . ActorType::Human->value . ' '));
        self::assertSame('padded.human', $resolver->resolve('usr_alice', '   '));

        $resolver->preload(['untyped_only' => 'empty.type.label'], '');
        $resolver->preload(['untyped_blank' => 'whitespace.type.label'], '   ');
        self::assertSame('empty.type.label', $resolver->resolve('untyped_only'));
        self::assertSame('empty.type.label', $resolver->resolve('untyped_only', ''));
        self::assertSame('whitespace.type.label', $resolver->resolve('untyped_blank'));
        self::assertSame('whitespace.type.label', $resolver->resolve('untyped_blank', '   '));
        self::assertSame(['shared_id' => 1], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);

        // Blank-type preloads remain untyped and must not pollute explicit typed lookups
        self::assertSame('repo.untyped.user', $resolver->resolve('untyped_only', ActorType::Human->value));
        self::assertSame(['shared_id' => 1, 'untyped_only' => 1], $userCalls);
        self::assertSame(['shared_id' => 1], $tokenCalls);
    }

    /**
     * @param list<User> $users
     * @param array<string, int> $calls
     */
    private function createSpyUserRepository(array $users, array &$calls): UserRepositoryInterface
    {
        return new class ($users, $calls) implements UserRepositoryInterface {
            /** @var array<string, User> */
            private array $byId = [];

            /** @var array<string, int> */
            private array $calls;

            /**
             * @param list<User> $users
             * @param array<string, int> $calls
             */
            public function __construct(array $users, array &$calls)
            {
                $this->calls = &$calls;
                foreach ($users as $user) {
                    $this->byId[$user->id] = $user;
                }
            }

            public function findById(string $id): ?User
            {
                $this->calls[$id] = ($this->calls[$id] ?? 0) + 1;

                return $this->byId[$id] ?? null;
            }

            public function findByUsername(string $username): ?User
            {
                foreach ($this->byId as $user) {
                    if ($user->username === $username) {
                        return $user;
                    }
                }

                return null;
            }

            public function findByEmail(string $email): ?User
            {
                $normalized = User::normalizeEmail($email);
                foreach ($this->byId as $user) {
                    if (User::normalizeEmail($user->email) === $normalized) {
                        return $user;
                    }
                }

                return null;
            }

            public function save(User $user): void
            {
                $this->byId[$user->id] = $user;
            }

            public function list(int $limit = 50, int $offset = 0): array
            {
                return array_slice(array_values($this->byId), $offset, $limit);
            }

            public function assignRole(string $userId, string $roleId): void {}

            public function revokeRole(string $userId, string $roleId): void {}
        };
    }

    /**
     * @param list<AgentToken> $tokens
     * @param array<string, int> $calls
     */
    private function createSpyAgentTokenRepository(array $tokens, array &$calls): AgentTokenRepositoryInterface
    {
        return new class ($tokens, $calls) implements AgentTokenRepositoryInterface {
            /** @var array<string, AgentToken> */
            private array $byId = [];

            /** @var array<string, int> */
            private array $calls;

            /**
             * @param list<AgentToken> $tokens
             * @param array<string, int> $calls
             */
            public function __construct(array $tokens, array &$calls)
            {
                $this->calls = &$calls;
                foreach ($tokens as $token) {
                    $this->byId[$token->id] = $token;
                }
            }

            public function findByTokenHash(string $tokenHash): ?AgentToken
            {
                return null;
            }

            public function findById(string $id): ?AgentToken
            {
                $this->calls[$id] = ($this->calls[$id] ?? 0) + 1;

                return $this->byId[$id] ?? null;
            }

            public function save(AgentToken $token): void
            {
                $this->byId[$token->id] = $token;
            }

            public function revoke(string $id, DateTimeImmutable $revokedAt): void {}

            public function touchLastUsed(string $id, DateTimeImmutable $lastUsedAt): void {}

            public function list(int $limit = 50, int $offset = 0): array
            {
                return array_slice(array_values($this->byId), $offset, $limit);
            }
        };
    }
}
