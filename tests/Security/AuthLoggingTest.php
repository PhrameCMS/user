<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\Tests\Support\SpyLoggerChannelFactory;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;

final class AuthLoggingTest extends TestCase
{
    /** @var array<string, string> */
    private static array $passwordHashCache = [];

    private InMemoryConnection $connection;
    private DatabaseUserRepository $users;
    private DatabaseSessionRepository $sessions;
    private DatabaseAgentTokenRepository $agentTokens;
    private DatabaseOneTimeLoginTokenRepository $oneTimeTokens;
    private DatabaseAuditLogger $audit;
    private FixedClock $clock;
    private SpyLoggerChannelFactory $loggerFactory;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();

        $this->users = new DatabaseUserRepository($this->connection);
        $this->sessions = new DatabaseSessionRepository($this->connection);
        $this->agentTokens = new DatabaseAgentTokenRepository($this->connection);
        $this->oneTimeTokens = new DatabaseOneTimeLoginTokenRepository($this->connection);
        $this->audit = new DatabaseAuditLogger($this->connection);
        $this->clock = new FixedClock(new DateTimeImmutable('2026-12-13T12:00:00+00:00', new DateTimeZone('UTC')));
        $this->loggerFactory = new SpyLoggerChannelFactory();
    }

    public function testFailedPasswordLoginsEmitNoticeWithoutPasswordOrHash(): void
    {
        $now = $this->clock->now();
        $aliceHash = $this->cachedPasswordHash('alice-valid-passphrase');
        $inactiveHash = $this->cachedPasswordHash('inactive-valid-passphrase');

        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $aliceHash,
        ));
        $this->users->save(new User(
            id: 'usr-inactive',
            username: 'inactive',
            email: 'inactive@example.com',
            active: false,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $inactiveHash,
        ));
        $this->users->save(new User(
            id: 'usr-nopass',
            username: 'nopass',
            email: 'nopass@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: null,
        ));

        $manager = new SessionManager($this->sessions, $this->users, $this->clock, $this->loggerFactory);

        // Successful login emits zero operational failure logs
        $manager->loginWithPassword('alice', 'alice-valid-passphrase');
        self::assertSame([], $this->loggerFactory->records());

        $cases = [
            [
                'username' => 'alice',
                'password' => 'wrong-candidate-passphrase',
                'forbidden' => ['wrong-candidate-passphrase', $aliceHash],
                'expectedContext' => [
                    'user_id' => 'usr-alice',
                    'identifier' => 'alice',
                    'reason' => 'invalid_password',
                ],
            ],
            [
                'username' => 'alice',
                'password' => '',
                'forbidden' => [$aliceHash],
                'expectedContext' => [
                    'user_id' => 'usr-alice',
                    'identifier' => 'alice',
                    'reason' => 'invalid_password',
                ],
            ],
            [
                'username' => '  Alice  ',
                'password' => 'another-wrong-passphrase',
                'forbidden' => ['another-wrong-passphrase', $aliceHash],
                'expectedContext' => [
                    'user_id' => null,
                    'identifier' => 'alice',
                    'reason' => 'unknown_user',
                ],
            ],
            [
                'username' => '',
                'password' => 'empty-user-passphrase',
                'forbidden' => ['empty-user-passphrase'],
                'expectedContext' => [
                    'user_id' => null,
                    'identifier' => '',
                    'reason' => 'unknown_user',
                ],
            ],
            [
                'username' => 'inactive',
                'password' => 'inactive-valid-passphrase',
                'forbidden' => ['inactive-valid-passphrase', $inactiveHash],
                'expectedContext' => [
                    'user_id' => 'usr-inactive',
                    'identifier' => 'inactive',
                    'reason' => 'inactive_user',
                ],
            ],
            [
                'username' => 'nopass',
                'password' => 'nopass-attempt-passphrase',
                'forbidden' => ['nopass-attempt-passphrase'],
                'expectedContext' => [
                    'user_id' => 'usr-nopass',
                    'identifier' => 'nopass',
                    'reason' => 'missing_password',
                ],
            ],
        ];

        foreach ($cases as $case) {
            $this->loggerFactory->clear();

            try {
                $manager->loginWithPassword($case['username'], $case['password']);
                self::fail(sprintf('Expected AuthenticationException for username "%s".', $case['username']));
            } catch (AuthenticationException) {
                $records = $this->loggerFactory->records();
                self::assertCount(1, $records);
                self::assertSame(SessionManager::LOG_CHANNEL, $records[0]['channel']);
                self::assertSame(LogLevel::NOTICE, $records[0]['level']);
                self::assertSame('Password login failed.', $records[0]['message']);
                self::assertSame($case['expectedContext'], $records[0]['context']);
                self::assertRecordExcludesSecrets($records[0], $case['forbidden']);
            }
        }
    }

    public function testFailedAgentTokenAuthEmitsWarningWithPrefixOnlyAndNoRawToken(): void
    {
        $manager = new AgentTokenManager($this->agentTokens, $this->clock, $this->loggerFactory);

        $valid = $manager->issue('healthy-bot', ['config.read'], id: 'tok-healthy');
        $manager->authenticate($valid->plaintextToken);
        self::assertSame([], $this->loggerFactory->records());

        // Invalid tokens: empty, wrong prefix, exact prefix-length (12), length 13, and full 74-char unknown token
        $unknownFullToken = 'phm_agent_' . str_repeat('a', 64);
        $invalidCases = [
            ['token' => '', 'expectedPrefix' => null, 'forbidden' => []],
            ['token' => 'not-an-agent-token-value', 'expectedPrefix' => null, 'forbidden' => ['not-an-agent-token-value']],
            ['token' => 'phm_agent_12', 'expectedPrefix' => null, 'forbidden' => ['phm_agent_12']],
            ['token' => 'phm_agent_123', 'expectedPrefix' => 'phm_agent_12', 'forbidden' => ['phm_agent_123']],
            [
                'token' => $unknownFullToken,
                'expectedPrefix' => 'phm_agent_aa',
                'forbidden' => [$unknownFullToken, hash('sha256', $unknownFullToken)],
            ],
        ];

        foreach ($invalidCases as $case) {
            $this->loggerFactory->clear();

            try {
                $manager->authenticate($case['token']);
                self::fail(sprintf('Expected AuthenticationException for token "%s".', $case['token']));
            } catch (AuthenticationException $e) {
                self::assertNotInstanceOf(TokenRevokedException::class, $e);
                self::assertNotInstanceOf(TokenExpiredException::class, $e);

                $records = $this->loggerFactory->records();
                self::assertCount(1, $records);
                self::assertSame(AgentTokenManager::LOG_CHANNEL, $records[0]['channel']);
                self::assertSame(LogLevel::WARNING, $records[0]['level']);
                self::assertSame('Agent token authentication failed.', $records[0]['message']);
                self::assertSame([
                    'token_prefix' => $case['expectedPrefix'],
                    'reason' => 'invalid',
                ], $records[0]['context']);
                self::assertRecordExcludesSecrets($records[0], $case['forbidden']);
            }
        }

        // Revoked token
        $revoked = $manager->issue('revoked-bot', ['config.read'], id: 'tok-revoked');
        $manager->revoke('tok-revoked');
        $this->loggerFactory->clear();

        try {
            $manager->authenticate($revoked->plaintextToken);
            self::fail('Expected TokenRevokedException for revoked token.');
        } catch (TokenRevokedException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(AgentTokenManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('Agent token authentication failed.', $records[0]['message']);
            self::assertSame([
                'token_prefix' => $revoked->token->tokenPrefix,
                'reason' => 'revoked',
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [
                $revoked->plaintextToken,
                hash('sha256', $revoked->plaintextToken),
            ]);
        }

        // Expired token
        $expiresAt = $this->clock->now()->modify('+5 minutes');
        $expired = $manager->issue('expired-bot', ['config.read'], expiresAt: $expiresAt, id: 'tok-expired');
        $this->clock->setNow($expiresAt);
        $this->loggerFactory->clear();

        try {
            $manager->authenticate($expired->plaintextToken);
            self::fail('Expected TokenExpiredException for expired token.');
        } catch (TokenExpiredException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(AgentTokenManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('Agent token authentication failed.', $records[0]['message']);
            self::assertSame([
                'token_prefix' => $expired->token->tokenPrefix,
                'reason' => 'expired',
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [
                $expired->plaintextToken,
                hash('sha256', $expired->plaintextToken),
            ]);
        }
    }

    public function testAgentTokenHashMismatchLogsWarningWithStoredPrefixOnly(): void
    {
        $now = $this->clock->now();
        $candidateToken = 'phm_agent_' . str_repeat('b', 64);

        $mismatchedToken = new AgentToken(
            id: 'tok-mismatch',
            name: 'tampered',
            tokenPrefix: 'phm_agent_ff',
            scopes: ['config.read'],
            onBehalfOf: null,
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $now,
            tokenHash: hash('sha256', 'phm_agent_' . str_repeat('c', 64)),
        );

        $repo = new class ($mismatchedToken) implements AgentTokenRepositoryInterface {
            public function __construct(private readonly AgentToken $token) {}

            public function findById(string $id): AgentToken
            {
                return $this->token;
            }

            public function findByTokenHash(string $tokenHash): AgentToken
            {
                return $this->token;
            }

            public function list(int $limit = 100, int $offset = 0): array
            {
                return [$this->token];
            }

            public function save(AgentToken $token): void {}

            public function revoke(string $id, DateTimeImmutable $revokedAt): void {}

            public function touchLastUsed(string $id, DateTimeImmutable $usedAt): void {}
        };

        $manager = new AgentTokenManager($repo, $this->clock, $this->loggerFactory);

        try {
            $manager->authenticate($candidateToken);
            self::fail('Expected AuthenticationException for mismatched stored hash.');
        } catch (AuthenticationException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(AgentTokenManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('Agent token authentication failed.', $records[0]['message']);
            self::assertSame([
                'token_prefix' => 'phm_agent_ff',
                'reason' => 'invalid',
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [$candidateToken, hash('sha256', $candidateToken)]);
        }
    }

    public function testOneTimeLoginFailuresEmitWarningAndRedemptionEmitsInfoWithoutRawToken(): void
    {
        $now = $this->clock->now();
        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));

        $manager = new OneTimeLoginManager(
            tokens: $this->oneTimeTokens,
            sessions: $this->sessions,
            users: $this->users,
            clock: $this->clock,
            auditLogger: $this->audit,
            loggerFactory: $this->loggerFactory,
        );

        // Empty and unknown tokens log warning with null token metadata
        foreach (['', 'unknown-one-time-token-value'] as $badToken) {
            $this->loggerFactory->clear();

            try {
                $manager->redeem($badToken);
                self::fail('Expected AuthenticationException for invalid one-time token.');
            } catch (AuthenticationException) {
                $records = $this->loggerFactory->records();
                self::assertCount(1, $records);
                self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
                self::assertSame(LogLevel::WARNING, $records[0]['level']);
                self::assertSame('One-time login token validation failed.', $records[0]['message']);
                self::assertSame([
                    'reason' => 'invalid',
                    'token_id' => null,
                    'user_id' => null,
                    'purpose' => null,
                ], $records[0]['context']);
                self::assertRecordExcludesSecrets(
                    $records[0],
                    $badToken !== '' ? [$badToken, hash('sha256', $badToken)] : [],
                );
            }
        }

        // Issuing and peeking a valid token emit no operational failure/redemption logs
        $this->loggerFactory->clear();
        $issued = $manager->issue('usr-alice', OneTimeLoginPurpose::Login, ttlSeconds: 600);
        $manager->peek($issued->plaintextToken);
        self::assertSame([], $this->loggerFactory->records());

        // Successful redemption logs info with zero secrets and preserves audit log records
        $this->loggerFactory->clear();
        $redeemed = $manager->redeem($issued->plaintextToken);
        $records = $this->loggerFactory->records();
        self::assertCount(1, $records);
        self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
        self::assertSame(LogLevel::INFO, $records[0]['level']);
        self::assertSame('One-time login token redeemed.', $records[0]['message']);
        self::assertSame([
            'token_id' => $issued->token->id,
            'user_id' => 'usr-alice',
            'purpose' => OneTimeLoginPurpose::Login->value,
            'session_id' => $redeemed->session->session->id,
        ], $records[0]['context']);
        self::assertRecordExcludesSecrets($records[0], [
            $issued->plaintextToken,
            hash('sha256', $issued->plaintextToken),
            $redeemed->session->plaintextToken,
            $redeemed->session->session->csrfToken,
        ]);

        // Audit records remain intact
        self::assertCount(2, $this->audit->recent(10));

        // Reused token logs warning on both peek() and redeem()
        $this->loggerFactory->clear();
        try {
            $manager->redeem($issued->plaintextToken);
            self::fail('Expected TokenRevokedException on reused one-time token.');
        } catch (TokenRevokedException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('One-time login token validation failed.', $records[0]['message']);
            self::assertSame([
                'reason' => 'reused',
                'token_id' => $issued->token->id,
                'user_id' => 'usr-alice',
                'purpose' => OneTimeLoginPurpose::Login->value,
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [
                $issued->plaintextToken,
                hash('sha256', $issued->plaintextToken),
            ]);
        }

        // Expired token logs warning
        $expiring = $manager->issue('usr-alice', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 300);
        $this->clock->setNow($now->modify('+300 seconds'));
        $this->loggerFactory->clear();

        try {
            $manager->redeem($expiring->plaintextToken);
            self::fail('Expected TokenExpiredException on expired one-time token.');
        } catch (TokenExpiredException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('One-time login token validation failed.', $records[0]['message']);
            self::assertSame([
                'reason' => 'expired',
                'token_id' => $expiring->token->id,
                'user_id' => 'usr-alice',
                'purpose' => OneTimeLoginPurpose::PasswordReset->value,
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [
                $expiring->plaintextToken,
                hash('sha256', $expiring->plaintextToken),
            ]);
        }

        // Deactivated user logs warning with reason inactive_user
        $this->clock->setNow($now);
        $forDeactivated = $manager->issue('usr-alice', OneTimeLoginPurpose::Login, ttlSeconds: 600);
        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: false,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));
        $this->loggerFactory->clear();

        try {
            $manager->peek($forDeactivated->plaintextToken);
            self::fail('Expected AuthenticationException for deactivated user.');
        } catch (AuthenticationException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('One-time login token validation failed.', $records[0]['message']);
            self::assertSame([
                'reason' => 'inactive_user',
                'token_id' => $forDeactivated->token->id,
                'user_id' => 'usr-alice',
                'purpose' => OneTimeLoginPurpose::Login->value,
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [
                $forDeactivated->plaintextToken,
                hash('sha256', $forDeactivated->plaintextToken),
            ]);
        }
    }

    public function testOneTimeLoginHashMismatchAndConcurrentConsumeRaceEmitWarning(): void
    {
        $now = $this->clock->now();
        $this->users->save(new User(
            id: 'usr-alice',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));

        $candidateToken = str_repeat('d', 64);

        // Case 1: Stored hash mismatch
        $mismatchedToken = new OneTimeLoginToken(
            id: 'otl_mismatch',
            userId: 'usr-alice',
            purpose: OneTimeLoginPurpose::Login,
            expiresAt: $now->modify('+10 minutes'),
            consumedAt: null,
            createdAt: $now,
            tokenHash: hash('sha256', str_repeat('e', 64)),
        );

        $mismatchManager = new OneTimeLoginManager(
            tokens: $this->createStubOneTimeRepo($mismatchedToken, consumeResult: true),
            sessions: $this->sessions,
            users: $this->users,
            clock: $this->clock,
            auditLogger: $this->audit,
            loggerFactory: $this->loggerFactory,
        );

        try {
            $mismatchManager->peek($candidateToken);
            self::fail('Expected AuthenticationException for mismatched hash.');
        } catch (AuthenticationException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('One-time login token validation failed.', $records[0]['message']);
            self::assertSame([
                'reason' => 'invalid',
                'token_id' => 'otl_mismatch',
                'user_id' => 'usr-alice',
                'purpose' => OneTimeLoginPurpose::Login->value,
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [$candidateToken, hash('sha256', $candidateToken)]);
        }

        // Case 2: Atomic consumeIfUnused race returns false
        $this->loggerFactory->clear();
        $raceToken = new OneTimeLoginToken(
            id: 'otl_race',
            userId: 'usr-alice',
            purpose: OneTimeLoginPurpose::PasswordReset,
            expiresAt: $now->modify('+10 minutes'),
            consumedAt: null,
            createdAt: $now,
            tokenHash: hash('sha256', $candidateToken),
        );

        $raceManager = new OneTimeLoginManager(
            tokens: $this->createStubOneTimeRepo($raceToken, consumeResult: false),
            sessions: $this->sessions,
            users: $this->users,
            clock: $this->clock,
            auditLogger: $this->audit,
            loggerFactory: $this->loggerFactory,
        );

        try {
            $raceManager->redeem($candidateToken);
            self::fail('Expected TokenRevokedException on concurrent consume race.');
        } catch (TokenRevokedException) {
            $records = $this->loggerFactory->records();
            self::assertCount(1, $records);
            self::assertSame(OneTimeLoginManager::LOG_CHANNEL, $records[0]['channel']);
            self::assertSame(LogLevel::WARNING, $records[0]['level']);
            self::assertSame('One-time login token validation failed.', $records[0]['message']);
            self::assertSame([
                'reason' => 'reused',
                'token_id' => 'otl_race',
                'user_id' => 'usr-alice',
                'purpose' => OneTimeLoginPurpose::PasswordReset->value,
            ], $records[0]['context']);
            self::assertRecordExcludesSecrets($records[0], [$candidateToken, hash('sha256', $candidateToken)]);
        }
    }

    private function createStubOneTimeRepo(
        OneTimeLoginToken $token,
        bool $consumeResult,
    ): OneTimeLoginTokenRepositoryInterface {
        return new class ($token, $consumeResult) implements OneTimeLoginTokenRepositoryInterface {
            public function __construct(
                private readonly OneTimeLoginToken $token,
                private readonly bool $consumeResult,
            ) {}

            public function save(OneTimeLoginToken $token, string $tokenHash): void {}

            public function findByTokenHash(string $tokenHash): OneTimeLoginToken
            {
                return $this->token;
            }

            public function consumeIfUnused(string $id, DateTimeImmutable $consumedAt): bool
            {
                return $this->consumeResult;
            }

            public function revokeAllForUser(
                string $userId,
                DateTimeImmutable $revokedAt,
                ?OneTimeLoginPurpose $purpose = null,
            ): void {}

            public function purgeExpired(DateTimeImmutable $now): int
            {
                return 0;
            }
        };
    }

    /**
     * @param array{channel: string, level: string, message: string, context: array<array-key, mixed>} $record
     * @param list<string> $forbiddenValues
     */
    private static function assertRecordExcludesSecrets(array $record, array $forbiddenValues): void
    {
        $encodedContext = json_encode($record['context'], JSON_THROW_ON_ERROR);

        foreach ($forbiddenValues as $secret) {
            self::assertStringNotContainsString($secret, $record['message']);
            self::assertStringNotContainsString($secret, $encodedContext);
        }
    }

    private function cachedPasswordHash(string $password): string
    {
        return self::$passwordHashCache[$password] ??= $this->users->hashPassword($password);
    }
}
