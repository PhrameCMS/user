<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PHPUnit\Framework\TestCase;

final class OneTimeLoginManagerAndRepositoryTest extends TestCase
{
    public function testIssueStoresOnlySha256HashPeekDoesNotConsumeAndRedeemMintsSingleUseSession(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'admin', active: true);

        $issued = $env['manager']->issue(
            userId: 'usr-1',
            purpose: OneTimeLoginPurpose::Login,
            ttlSeconds: 600,
            redirectPath: '/admin/content',
        );

        self::assertSame(64, strlen($issued->plaintextToken));
        self::assertStringStartsWith('otl_', $issued->token->id);
        self::assertSame('usr-1', $issued->token->userId);
        self::assertSame(OneTimeLoginPurpose::Login, $issued->token->purpose);
        self::assertSame('/admin/content', $issued->token->redirectPath);
        self::assertNull($issued->token->consumedAt);

        // Token hash must be SHA-256 of plaintext, and never leaked in toArray/jsonSerialize/debugInfo
        $expectedHash = hash('sha256', $issued->plaintextToken);
        self::assertSame($expectedHash, $issued->token->tokenHash());
        self::assertArrayNotHasKey('tokenHash', $issued->token->toArray());
        self::assertArrayNotHasKey('token_hash', $issued->token->toArray());
        self::assertArrayNotHasKey('tokenHash', $issued->token->jsonSerialize());
        self::assertArrayNotHasKey('tokenHash', $issued->token->__debugInfo());
        self::assertSame('[REDACTED]', $issued->__debugInfo()['plaintext_token']);

        $rawRow = $env['connection']->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('id', '=', $issued->token->id)
            ->first();
        self::assertNotNull($rawRow);
        self::assertSame($expectedHash, $rawRow['token_hash']);
        self::assertNotSame($issued->plaintextToken, $rawRow['token_hash']);

        // Calling peek() multiple times succeeds without consuming the token
        $peek1 = $env['manager']->peek($issued->plaintextToken);
        $peek2 = $env['manager']->peek($issued->plaintextToken);
        self::assertSame($issued->token->id, $peek1->id);
        self::assertSame($issued->token->id, $peek2->id);
        self::assertNull($peek2->consumedAt);

        // redeem() consumes atomically and mints a working session
        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:02:00+00:00', new DateTimeZone('UTC')));
        $redeemed = $env['manager']->redeem($issued->plaintextToken, 3600);

        self::assertSame('usr-1', $redeemed->user->id);
        self::assertSame($issued->token->id, $redeemed->token->id);
        self::assertNotNull($redeemed->token->consumedAt);
        self::assertSame($env['clock']->now()->getTimestamp(), $redeemed->token->consumedAt->getTimestamp());

        $authenticated = $env['sessionManager']->authenticate($redeemed->session->plaintextToken);
        self::assertSame('usr-1', $authenticated->actor->id());
        self::assertSame($redeemed->session->session->id, $authenticated->session->id);

        // Replay of peek() and redeem() must fail with TokenRevokedException
        try {
            $env['manager']->peek($issued->plaintextToken);
            self::fail('Expected TokenRevokedException on peek after redeem.');
        } catch (TokenRevokedException) {
            $this->addToAssertionCount(1);
        }

        try {
            $env['manager']->redeem($issued->plaintextToken);
            self::fail('Expected TokenRevokedException on second redeem.');
        } catch (TokenRevokedException) {
            $this->addToAssertionCount(1);
        }

        // Audit logs record both issue and redeem with accurate dryRun/success/actor/target and no secret leakage
        $audits = $env['audit']->recent(10);
        self::assertCount(2, $audits);
        $byOperation = [];
        foreach ($audits as $record) {
            $byOperation[$record->operation] = $record;
            self::assertFalse($record->dryRun);
            self::assertTrue($record->success);
            self::assertSame('user:usr-1', $record->target);
            $encoded = json_encode($record->metadata, JSON_THROW_ON_ERROR);
            self::assertStringNotContainsString($issued->plaintextToken, $encoded);
            self::assertStringNotContainsString($expectedHash, $encoded);
            self::assertStringNotContainsString($redeemed->session->plaintextToken, $encoded);
            self::assertSame($issued->token->id, $record->metadata['token_id']);
        }
        self::assertArrayHasKey('user.one_time_login.issue', $byOperation);
        self::assertArrayHasKey('user.one_time_login.redeem', $byOperation);
        self::assertSame('system', $byOperation['user.one_time_login.issue']->actorId);
        self::assertNull($byOperation['user.one_time_login.issue']->sessionId);
        self::assertSame('usr-1', $byOperation['user.one_time_login.redeem']->actorId);
        self::assertSame($redeemed->session->session->id, $byOperation['user.one_time_login.redeem']->sessionId);
    }

    public function testExpiredUnknownEmptyAndInactiveUserTokensAreRejected(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'alice', active: true);
        $this->seedUser($env['users'], 'usr-inactive', 'disabled', active: false);

        // Unknown / empty tokens
        foreach (['', 'not-a-valid-token'] as $badToken) {
            try {
                $env['manager']->peek($badToken);
                self::fail('Expected AuthenticationException for invalid token.');
            } catch (AuthenticationException) {
                $this->addToAssertionCount(1);
            }

            try {
                $env['manager']->redeem($badToken);
                self::fail('Expected AuthenticationException for invalid token on redeem.');
            } catch (AuthenticationException) {
                $this->addToAssertionCount(1);
            }
        }

        // Issue fails for unknown or inactive user
        try {
            $env['manager']->issue('usr-missing');
            self::fail('Expected UserException for missing user.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        try {
            $env['manager']->issue('usr-inactive');
            self::fail('Expected UserException for inactive user.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        // Expiry check on peek() and redeem()
        $issued = $env['manager']->issue('usr-1', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 300);
        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:05:00+00:00', new DateTimeZone('UTC')));

        try {
            $env['manager']->peek($issued->plaintextToken);
            self::fail('Expected TokenExpiredException on peek at exact expiry.');
        } catch (TokenExpiredException) {
            $this->addToAssertionCount(1);
        }

        try {
            $env['manager']->redeem($issued->plaintextToken);
            self::fail('Expected TokenExpiredException on redeem at exact expiry.');
        } catch (TokenExpiredException) {
            $this->addToAssertionCount(1);
        }

        // User deactivated after token issuance fails peek() and redeem()
        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC')));
        $issued2 = $env['manager']->issue('usr-1', ttlSeconds: 600);
        $now = $env['clock']->now();
        $env['users']->save(new User('usr-1', 'alice', 'alice@example.com', false, [], $now, $now));

        try {
            $env['manager']->peek($issued2->plaintextToken);
            self::fail('Expected AuthenticationException for deactivated user on peek.');
        } catch (AuthenticationException) {
            $this->addToAssertionCount(1);
        }

        try {
            $env['manager']->redeem($issued2->plaintextToken);
            self::fail('Expected AuthenticationException for deactivated user on redeem.');
        } catch (AuthenticationException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testValidationGuardsForTtlAndRedirectPath(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'alice', active: true);

        foreach ([0, -10, OneTimeLoginManager::MAX_TTL_SECONDS + 1] as $badTtl) {
            try {
                $env['manager']->issue('usr-1', ttlSeconds: $badTtl);
                self::fail(sprintf('Expected UserException for invalid TTL %d.', $badTtl));
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }

        foreach (['', 'admin', 'https://evil.example/phish', '//evil.example/phish', "/admin\r\nX-Injected: 1", '/admin\\bad', '/' . str_repeat('a', 255)] as $badRedirect) {
            try {
                $env['manager']->issue('usr-1', redirectPath: $badRedirect);
                self::fail(sprintf('Expected UserException for unsafe redirect "%s".', $badRedirect));
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }

        $maxLengthRedirect = '/' . str_repeat('a', OneTimeLoginManager::MAX_REDIRECT_PATH_LENGTH - 1);
        self::assertSame(OneTimeLoginManager::MAX_REDIRECT_PATH_LENGTH, strlen($maxLengthRedirect));
        $boundaryRedirectToken = $env['manager']->issue('usr-1', redirectPath: $maxLengthRedirect);
        self::assertSame($maxLengthRedirect, $boundaryRedirectToken->token->redirectPath);

        $valid = $env['manager']->issue('usr-1', ttlSeconds: OneTimeLoginManager::MAX_TTL_SECONDS);
        try {
            $env['manager']->redeem($valid->plaintextToken, sessionTtlSeconds: 0);
            self::fail('Expected UserException for non-positive session TTL.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        // Non-positive session TTL must fail before consuming the one-time login token
        self::assertSame($valid->token->id, $env['manager']->peek($valid->plaintextToken)->id);
        $redeemed = $env['manager']->redeem($valid->plaintextToken);
        self::assertSame(
            $env['clock']->now()->getTimestamp() + SessionManager::DEFAULT_TTL_SECONDS,
            $redeemed->session->session->expiresAt->getTimestamp(),
        );
    }

    public function testRevokeAllForUserByPurposeAndPurgeExpired(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'alice', active: true);
        $this->seedUser($env['users'], 'usr-2', 'bob', active: true);

        $loginToken = $env['manager']->issue('usr-1', OneTimeLoginPurpose::Login, ttlSeconds: 600);
        $resetToken = $env['manager']->issue('usr-1', OneTimeLoginPurpose::PasswordReset, ttlSeconds: 600);
        $otherUserToken = $env['manager']->issue('usr-2', OneTimeLoginPurpose::Login, ttlSeconds: 120);

        // Revoke only PasswordReset tokens for usr-1
        $env['manager']->revokeAllForUser('usr-1', OneTimeLoginPurpose::PasswordReset);

        self::assertSame($loginToken->token->id, $env['manager']->peek($loginToken->plaintextToken)->id);
        try {
            $env['manager']->peek($resetToken->plaintextToken);
            self::fail('Expected PasswordReset token to be revoked.');
        } catch (TokenRevokedException) {
            $this->addToAssertionCount(1);
        }

        // Revoke all remaining tokens for usr-1 (purpose: null)
        $env['manager']->revokeAllForUser('usr-1');
        try {
            $env['manager']->peek($loginToken->plaintextToken);
            self::fail('Expected Login token to be revoked.');
        } catch (TokenRevokedException) {
            $this->addToAssertionCount(1);
        }

        // Bob's token unaffected until it expires
        self::assertSame($otherUserToken->token->id, $env['manager']->peek($otherUserToken->plaintextToken)->id);

        // Advance clock past Bob's 120s TTL (still before Alice's 600s TTL)
        $env['clock']->setNow(new DateTimeImmutable('2026-11-25T12:03:00+00:00', new DateTimeZone('UTC')));
        self::assertSame(1, $env['manager']->purgeExpired());
        self::assertNull($env['tokens']->findByTokenHash(hash('sha256', $otherUserToken->plaintextToken)));
        self::assertNotNull($env['tokens']->findByTokenHash(hash('sha256', $loginToken->plaintextToken)));
    }

    public function testRepositoryAtomicConsumeIfUnusedAndValidationGuards(): void
    {
        $env = $this->createEnvironment();
        $this->seedUser($env['users'], 'usr-1', 'alice', active: true);
        $now = $env['clock']->now();

        $token = new OneTimeLoginToken(
            id: 'otl_manual_1',
            userId: 'usr-1',
            purpose: OneTimeLoginPurpose::Login,
            expiresAt: $now->modify('+10 minutes'),
            consumedAt: null,
            createdAt: $now,
        );

        try {
            $env['tokens']->save($token, '');
            self::fail('Expected UserException for empty tokenHash.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        $hash = hash('sha256', 'secret-value');
        $env['tokens']->save($token, $hash);

        // Update path in save() works
        $updated = new OneTimeLoginToken(
            id: 'otl_manual_1',
            userId: 'usr-1',
            purpose: OneTimeLoginPurpose::PasswordReset,
            expiresAt: $now->modify('+15 minutes'),
            consumedAt: null,
            createdAt: $now,
            redirectPath: '/admin',
        );
        $env['tokens']->save($updated, $hash);
        $loaded = $env['tokens']->findByTokenHash($hash);
        self::assertNotNull($loaded);
        self::assertSame(OneTimeLoginPurpose::PasswordReset, $loaded->purpose);
        self::assertSame('/admin', $loaded->redirectPath);

        // First consumeIfUnused succeeds; second returns false
        self::assertTrue($env['tokens']->consumeIfUnused('otl_manual_1', $now));
        self::assertFalse($env['tokens']->consumeIfUnused('otl_manual_1', $now));
    }

    /**
     * @return array{
     *     connection: InMemoryConnection,
     *     clock: FixedClock,
     *     users: DatabaseUserRepository,
     *     sessions: DatabaseSessionRepository,
     *     tokens: DatabaseOneTimeLoginTokenRepository,
     *     audit: DatabaseAuditLogger,
     *     sessionManager: SessionManager,
     *     manager: OneTimeLoginManager,
     * }
     */
    private function createEnvironment(): array
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();

        $clock = new FixedClock(new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC')));
        $users = new DatabaseUserRepository($connection);
        $sessions = new DatabaseSessionRepository($connection);
        $tokens = new DatabaseOneTimeLoginTokenRepository($connection);
        $audit = new DatabaseAuditLogger($connection);
        $sessionManager = new SessionManager($sessions, $users, $clock);
        $manager = new OneTimeLoginManager($tokens, $sessions, $users, $clock, $audit);

        return [
            'connection' => $connection,
            'clock' => $clock,
            'users' => $users,
            'sessions' => $sessions,
            'tokens' => $tokens,
            'audit' => $audit,
            'sessionManager' => $sessionManager,
            'manager' => $manager,
        ];
    }

    private function seedUser(DatabaseUserRepository $users, string $id, string $username, bool $active): void
    {
        $now = new DateTimeImmutable('2026-11-25T12:00:00+00:00', new DateTimeZone('UTC'));
        $users->save(new User(
            id: $id,
            username: $username,
            email: $username . '@example.com',
            active: $active,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));
    }
}
