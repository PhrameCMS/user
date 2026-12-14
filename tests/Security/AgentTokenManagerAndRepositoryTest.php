<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Contract\ClientErrorExceptionInterface;
use PhrameCms\Core\Exception\DomainErrorCategory;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PHPUnit\Framework\TestCase;

final class AgentTokenManagerAndRepositoryTest extends TestCase
{
    private InMemoryConnection $connection;
    private DatabaseAgentTokenRepository $repository;
    private FixedClock $clock;
    private AgentTokenManager $manager;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();
        $this->repository = new DatabaseAgentTokenRepository($this->connection);
        $this->clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $this->manager = new AgentTokenManager($this->repository, $this->clock);
    }

    public function testIssuePersistsOnlySha256HashAndPrefixAndAuthenticatesActor(): void
    {
        $expiresAt = new DateTimeImmutable('2026-11-23T13:00:00+00:00', new DateTimeZone('UTC'));
        $issued = $this->manager->issue(
            name: 'ci-publisher',
            scopes: ['entity.article.create', 'config.read'],
            onBehalfOf: 'usr-42',
            expiresAt: $expiresAt,
            id: 'tok-1',
        );

        $plaintext = $issued->plaintextToken;
        self::assertStringStartsWith('phm_agent_', $plaintext);
        self::assertSame(74, strlen($plaintext));
        self::assertSame(substr($plaintext, 0, 12), $issued->token->tokenPrefix);
        self::assertSame(hash('sha256', $plaintext), $issued->token->tokenHash());
        self::assertStringNotContainsString($plaintext, json_encode($issued->token, JSON_THROW_ON_ERROR));

        // Verify raw DB row does not contain plaintext token
        $rawRow = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->where('id', '=', 'tok-1')
            ->first();
        self::assertNotNull($rawRow);
        self::assertSame(hash('sha256', $plaintext), $rawRow['token_hash']);
        self::assertSame(substr($plaintext, 0, 12), $rawRow['token_prefix']);
        self::assertStringNotContainsString($plaintext, json_encode($rawRow, JSON_THROW_ON_ERROR));

        // Authenticate at T+10m (before expiration)
        $authTime = new DateTimeImmutable('2026-11-23T12:10:00+00:00', new DateTimeZone('UTC'));
        $this->clock->setNow($authTime);

        $actor = $this->manager->authenticate($plaintext, 'sess-mcp-1');
        self::assertSame('tok-1', $actor->id());
        self::assertSame('ci-publisher', $actor->displayName());
        self::assertSame('ci-publisher', $actor->displayLabel());
        self::assertSame(ActorType::Agent, $actor->type());
        self::assertSame(['entity.article.create', 'config.read'], $actor->scopes());
        self::assertSame('usr-42', $actor->onBehalfOf());
        self::assertSame('sess-mcp-1', $actor->sessionId());

        self::assertNull($this->repository->findById('missing-token'));
        self::assertNull($this->repository->findByTokenHash(hash('sha256', 'missing')));

        $reloaded = $this->repository->findById('tok-1');
        self::assertNotNull($reloaded);
        self::assertNotNull($reloaded->lastUsedAt);
        self::assertSame($authTime->getTimestamp(), $reloaded->lastUsedAt->getTimestamp());
    }

    public function testAuthenticateRejectsInvalidTokens(): void
    {
        $this->manager->issue('bot', ['config.read'], id: 'tok-valid');

        foreach (['', 'invalid-prefix', 'phm_agent_' . str_repeat('a', 64)] as $badToken) {
            try {
                $this->manager->authenticate($badToken);
                self::fail(sprintf('Expected AuthenticationException for token "%s".', $badToken));
            } catch (AuthenticationException $e) {
                self::assertNotInstanceOf(TokenExpiredException::class, $e);
                self::assertNotInstanceOf(TokenRevokedException::class, $e);
            }
        }
    }

    public function testAuthenticateRejectsExpiredTokenAtAndAfterExpiryBoundary(): void
    {
        $expiresAt = new DateTimeImmutable('2026-11-23T13:00:00+00:00', new DateTimeZone('UTC'));
        $issued = $this->manager->issue('short-lived', ['config.read'], expiresAt: $expiresAt, id: 'tok-exp');

        // 1 second before expiration still succeeds
        $this->clock->setNow(new DateTimeImmutable('2026-11-23T12:59:59+00:00', new DateTimeZone('UTC')));
        $actor = $this->manager->authenticate($issued->plaintextToken);
        self::assertSame('tok-exp', $actor->id());

        // Exact boundary (expiresAt <= now) must reject with TokenExpiredException
        $this->clock->setNow($expiresAt);
        try {
            $this->manager->authenticate($issued->plaintextToken);
            self::fail('Expected TokenExpiredException at exact expiration timestamp.');
        } catch (TokenExpiredException) {
            $this->addToAssertionCount(1);
        }

        // After expiration also rejects
        $this->clock->setNow(new DateTimeImmutable('2026-11-23T13:05:00+00:00', new DateTimeZone('UTC')));
        $this->expectException(TokenExpiredException::class);
        $this->manager->authenticate($issued->plaintextToken);
    }

    public function testAuthenticateRejectsRevokedToken(): void
    {
        $issued = $this->manager->issue('revocable', ['config.read'], id: 'tok-rev');

        $this->clock->setNow(new DateTimeImmutable('2026-11-23T12:05:00+00:00', new DateTimeZone('UTC')));
        $this->manager->revoke('tok-rev');

        $stored = $this->repository->findById('tok-rev');
        self::assertNotNull($stored);
        self::assertNotNull($stored->revokedAt);

        $this->expectException(TokenRevokedException::class);
        $this->manager->authenticate($issued->plaintextToken);
    }

    public function testIssueRejectsEmptyName(): void
    {
        $this->expectException(UserException::class);
        $this->manager->issue('   ', []);
    }

    public function testRepositoryListingUpdatingAndHashRequirement(): void
    {
        $t1 = $this->manager->issue('first', ['s1']);
        $this->clock->setNow(new DateTimeImmutable('2026-11-23T12:01:00+00:00', new DateTimeZone('UTC')));
        $t2 = $this->manager->issue('second', ['s2']);

        $all = $this->repository->list();
        self::assertCount(2, $all);
        self::assertSame($t1->token->id, $all[0]->id);
        self::assertSame($t2->token->id, $all[1]->id);

        $paged = $this->repository->list(limit: 1, offset: 1);
        self::assertCount(1, $paged);
        self::assertSame($t2->token->id, $paged[0]->id);
        self::assertSame([], $this->repository->list(limit: 0));

        // Update existing token metadata without passing tokenHash preserves existing hash
        $updated = new AgentToken(
            id: $t1->token->id,
            name: 'first-renamed',
            tokenPrefix: $t1->token->tokenPrefix,
            scopes: ['s1', 's3'],
            onBehalfOf: null,
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $t1->token->createdAt,
        );
        $this->repository->save($updated);

        $actor = $this->manager->authenticate($t1->plaintextToken);
        self::assertSame(['s1', 's3'], $actor->scopes());
        self::assertSame('first-renamed', $actor->displayName());
        self::assertSame('first-renamed', $actor->displayLabel());

        // Creating a brand-new token without tokenHash throws UserException
        $this->expectException(UserException::class);
        $this->repository->save(new AgentToken(
            id: 'tok-nohash',
            name: 'broken',
            tokenPrefix: 'phm_agent_00',
            scopes: [],
            onBehalfOf: null,
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $this->clock->now(),
        ));
    }

    public function testRepositoryListRejectsNegativeBounds(): void
    {
        $this->expectException(UserException::class);
        $this->repository->list(limit: -1);
    }

    public function testRepositoryListRejectsNegativeOffsetAndManagerDefaultsToSystemClock(): void
    {
        $defaultClockManager = new AgentTokenManager($this->repository);
        $issued = $defaultClockManager->issue('default-clock-bot', ['config.read']);
        self::assertStringStartsWith('tok_', $issued->token->id);
        self::assertNull($issued->token->onBehalfOf);
        self::assertNull($issued->token->expiresAt);

        $actor = $defaultClockManager->authenticate($issued->plaintextToken);
        self::assertSame($issued->token->id, $actor->id());

        $this->expectException(UserException::class);
        $this->repository->list(offset: -1);
    }

    public function testRepositorySaveMapsDuplicateTokenHashToResourceConflictException(): void
    {
        $now = $this->clock->now();
        $sharedHash = hash('sha256', 'shared-token-value');

        $this->repository->save(new AgentToken(
            id: 'tok-dup-1',
            name: 'first-bot',
            tokenPrefix: 'phm_agent_aa',
            scopes: ['entity.read'],
            onBehalfOf: null,
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $now,
            tokenHash: $sharedHash,
        ));

        try {
            $this->repository->save(new AgentToken(
                id: 'tok-dup-2',
                name: 'second-bot',
                tokenPrefix: 'phm_agent_bb',
                scopes: ['entity.read'],
                onBehalfOf: null,
                expiresAt: null,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $now,
                tokenHash: $sharedHash,
            ));
            self::fail('Expected ResourceConflictException on duplicate token_hash insert.');
        } catch (ResourceConflictException $e) {
            self::assertInstanceOf(UserException::class, $e);
            self::assertInstanceOf(ClientErrorExceptionInterface::class, $e);
            self::assertSame(DomainErrorCategory::Conflict, $e->errorCategory());
            self::assertSame(0, $e->getCode());
            self::assertSame('Agent token "tok-dup-2" violates a unique constraint.', $e->getMessage());
            self::assertInstanceOf(UniqueConstraintViolationException::class, $e->getPrevious());
        }
    }
}
