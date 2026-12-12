<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\OneTimeLoginManagerInterface;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\SessionIssuer;
use PhrameCms\User\Security\SessionManager;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;

final class SessionIssuerTest extends TestCase
{
    public function testAssertValidTtlAcceptsPositiveAndRejectsNonPositive(): void
    {
        SessionIssuer::assertValidTtl(1);
        SessionIssuer::assertValidTtl(SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS);
        $this->addToAssertionCount(2);

        foreach ([0, -1, -3600] as $invalidTtl) {
            try {
                SessionIssuer::assertValidTtl($invalidTtl);
                self::fail(sprintf('Expected UserException for TTL %d.', $invalidTtl));
            } catch (UserException $e) {
                self::assertSame('Session TTL must be a positive integer.', $e->getMessage());
            }
        }
    }

    public function testIssueMintsAndPersistsUniqueSessionsWithExpectedFormatAndTimestamps(): void
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();
        $sessions = new DatabaseSessionRepository($connection);

        $now = new DateTimeImmutable('2026-12-11T15:00:00+00:00', new DateTimeZone('UTC'));

        (new DatabaseUserRepository($connection))->save(new User(
            id: 'usr-1',
            username: 'user1',
            email: 'user1@example.com',
            active: true,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        ));

        $first = SessionIssuer::issue($sessions, 'usr-1', 3600, $now);
        $second = SessionIssuer::issue($sessions, 'usr-1', 3600, $now);

        self::assertMatchesRegularExpression('/\Asess_[0-9a-f]{32}\z/', $first->session->id);
        self::assertSame('usr-1', $first->session->userId);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $first->plaintextToken);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $first->session->csrfToken);
        self::assertNotSame($first->plaintextToken, $first->session->csrfToken);
        self::assertSame(hash('sha256', $first->plaintextToken), $first->session->tokenHash());
        self::assertSame($now->getTimestamp(), $first->session->createdAt->getTimestamp());
        self::assertSame($now->getTimestamp() + 3600, $first->session->expiresAt->getTimestamp());
        self::assertNull($first->session->revokedAt);
        self::assertNull($first->session->lastSeenAt);

        $reloaded = $sessions->findByTokenHash(hash('sha256', $first->plaintextToken));
        self::assertNotNull($reloaded);
        self::assertSame($first->session->id, $reloaded->id);
        self::assertSame($first->session->csrfToken, $reloaded->csrfToken);

        self::assertNotSame($first->session->id, $second->session->id);
        self::assertNotSame($first->plaintextToken, $second->plaintextToken);
        self::assertNotSame($first->session->csrfToken, $second->session->csrfToken);
    }

    public function testIssueRejectsNonPositiveTtlWithoutPersistingSession(): void
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();
        $sessions = new DatabaseSessionRepository($connection);
        $now = new DateTimeImmutable('2026-12-11T15:00:00+00:00', new DateTimeZone('UTC'));

        foreach ([0, -10] as $invalidTtl) {
            try {
                SessionIssuer::issue($sessions, 'usr-1', $invalidTtl, $now);
                self::fail(sprintf('Expected UserException for TTL %d.', $invalidTtl));
            } catch (UserException $e) {
                self::assertSame('Session TTL must be a positive integer.', $e->getMessage());
            }
        }

        self::assertSame(
            [],
            $connection->query()->table(UserSchemaInstaller::TABLE_SESSIONS)->get(),
        );
    }

    public function testContractsDecoupledFromSessionManagerAndPreserveBcConstant(): void
    {
        self::assertSame(28800, SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS);
        self::assertSame(SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS, SessionManager::DEFAULT_TTL_SECONDS);

        $contractLogin = new ReflectionMethod(SessionAuthenticatorInterface::class, 'loginWithPassword');
        $contractLoginParams = $contractLogin->getParameters();
        self::assertSame(SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS, $contractLoginParams[2]->getDefaultValue());
        $loginDoc = $contractLogin->getDocComment();
        self::assertIsString($loginDoc);
        self::assertStringContainsString('@throws UserException', $loginDoc);

        $contractRedeem = new ReflectionMethod(OneTimeLoginManagerInterface::class, 'redeem');
        $contractRedeemParams = $contractRedeem->getParameters();
        self::assertSame(SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS, $contractRedeemParams[1]->getDefaultValue());
        self::assertSame(
            SessionAuthenticatorInterface::class . '::DEFAULT_TTL_SECONDS',
            $contractRedeemParams[1]->getDefaultValueConstantName(),
        );

        $concreteRedeem = new ReflectionMethod(OneTimeLoginManager::class, 'redeem');
        $concreteRedeemParams = $concreteRedeem->getParameters();
        self::assertSame(SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS, $concreteRedeemParams[1]->getDefaultValue());
        self::assertSame(
            SessionAuthenticatorInterface::class . '::DEFAULT_TTL_SECONDS',
            $concreteRedeemParams[1]->getDefaultValueConstantName(),
        );

        $otlContractSource = file_get_contents(dirname(__DIR__, 2) . '/src/Contract/OneTimeLoginManagerInterface.php');
        self::assertIsString($otlContractSource);
        self::assertStringNotContainsString('PhrameCms\\User\\Security\\', $otlContractSource);

        $sessionContractSource = file_get_contents(dirname(__DIR__, 2) . '/src/Contract/SessionAuthenticatorInterface.php');
        self::assertIsString($sessionContractSource);
        self::assertStringNotContainsString('PhrameCms\\User\\Security\\', $sessionContractSource);

        $contractFiles = glob(dirname(__DIR__, 2) . '/src/Contract/*.php');
        self::assertIsArray($contractFiles);
        self::assertNotEmpty($contractFiles);
        foreach ($contractFiles as $file) {
            $contents = file_get_contents($file);
            self::assertIsString($contents);
            self::assertStringNotContainsString(
                'PhrameCms\\User\\Security\\SessionManager',
                $contents,
                sprintf('Contract file %s must not import concrete SessionManager.', basename($file)),
            );
        }
    }
}
