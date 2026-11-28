<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Audit;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Audit\DatabaseAuditLogger;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

final class DatabaseAuditLoggerTest extends TestCase
{
    private InMemoryConnection $connection;
    private DatabaseAuditLogger $logger;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();
        $this->logger = new DatabaseAuditLogger($this->connection);
    }

    public function testImplementsRequiredInterfacesAndIsAppendOnly(): void
    {
        self::assertInstanceOf(AuditLoggerInterface::class, $this->logger);
        self::assertInstanceOf(AuditRepositoryInterface::class, $this->logger);

        $reflection = new ReflectionClass(DatabaseAuditLogger::class);
        $methodNames = array_map(
            static fn($m): string => strtolower($m->getName()),
            $reflection->getMethods(),
        );

        foreach ($methodNames as $name) {
            self::assertStringNotContainsString('update', $name);
            self::assertStringNotContainsString('delete', $name);
            self::assertStringNotContainsString('clear', $name);
        }
    }

    public function testAppendAndRecentWithActorAndOperationFilters(): void
    {
        $t1 = new DateTimeImmutable('2026-11-23T10:00:00+00:00', new DateTimeZone('UTC'));
        $t2 = new DateTimeImmutable('2026-11-23T10:00:00+00:00', new DateTimeZone('UTC'));
        $t3 = new DateTimeImmutable('2026-11-23T10:05:00+00:00', new DateTimeZone('UTC'));

        $this->logger->record(new AuditRecord(
            id: 'aud-1',
            occurredAt: $t1,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: 'sess-1',
            operation: 'user.login',
            target: 'usr-1',
            dryRun: false,
            success: true,
            metadata: ['ip' => '127.0.0.1'],
        ));

        $this->logger->append(new AuditRecord(
            id: 'aud-2',
            occurredAt: $t2,
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'entity.create',
            target: 'node-9',
            dryRun: true,
            success: true,
            beforeHash: 'h0',
            afterHash: 'h1',
            correlationId: 'corr-2',
            metadata: ['count' => 1],
        ));

        $this->logger->append(new AuditRecord(
            id: 'aud-3',
            occurredAt: $t3,
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'user.login',
            target: 'tok-1',
            dryRun: false,
            success: false,
        ));

        $all = $this->logger->recent();
        self::assertCount(3, $all);
        // Most recent first (aud-3 at 10:05, then aud-2 inserted after aud-1 at 10:00)
        self::assertSame(['aud-3', 'aud-2', 'aud-1'], array_map(static fn(AuditRecord $r): string => $r->id, $all));

        self::assertSame(ActorType::Agent, $all[1]->actorType);
        self::assertTrue($all[1]->dryRun);
        self::assertTrue($all[1]->success);
        self::assertSame('h0', $all[1]->beforeHash);
        self::assertSame('h1', $all[1]->afterHash);
        self::assertSame('corr-2', $all[1]->correlationId);
        self::assertSame(['count' => 1], $all[1]->metadata);

        // Filter by actorId
        $byActor = $this->logger->recent(actorId: 'tok-1');
        self::assertSame(['aud-3', 'aud-2'], array_map(static fn(AuditRecord $r): string => $r->id, $byActor));

        // Filter by operation
        $byOperation = $this->logger->recent(operation: 'user.login');
        self::assertSame(['aud-3', 'aud-1'], array_map(static fn(AuditRecord $r): string => $r->id, $byOperation));

        // Combined filter
        $combined = $this->logger->recent(actorId: 'tok-1', operation: 'user.login');
        self::assertCount(1, $combined);
        self::assertSame('aud-3', $combined[0]->id);
        self::assertFalse($combined[0]->success);

        // Limit behavior
        $limited = $this->logger->recent(limit: 2);
        self::assertCount(2, $limited);
        self::assertSame([], $this->logger->recent(limit: 0));
    }

    public function testRedactsSensitiveMetadataKeysCaseInsensitivelyAndRecursively(): void
    {
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC'));

        $this->logger->append(new AuditRecord(
            id: 'aud-redact',
            occurredAt: $now,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: null,
            operation: 'auth.attempt',
            target: null,
            dryRun: false,
            success: false,
            metadata: [
                'password' => 'plain-pw-1',
                'PASSWORD' => 'plain-pw-2',
                'token' => 'phm_agent_supersecret',
                'authorization' => 'Bearer phm_agent_supersecret',
                'secret' => 'top-secret',
                'tokenPrefix' => 'phm_agent_12',
                'token_id' => 'tok-12',
                'ip' => '10.0.0.5',
                'items' => [
                    ['secret' => 'list-secret', 'label' => 'safe'],
                ],
                'nested' => [
                    'clientSecret' => 'nested-secret',
                    'access_token' => 'nested-token',
                    'Authorization' => 'Bearer nested-auth',
                    'newPassword' => 'nested-pw',
                    'safeKey' => 'ok',
                ],
            ],
        ));

        $records = $this->logger->recent();
        self::assertCount(1, $records);

        $metadata = $records[0]->metadata;
        self::assertSame('[REDACTED]', $metadata['password']);
        self::assertSame('[REDACTED]', $metadata['PASSWORD']);
        self::assertSame('[REDACTED]', $metadata['token']);
        self::assertSame('[REDACTED]', $metadata['authorization']);
        self::assertSame('[REDACTED]', $metadata['secret']);
        self::assertSame('phm_agent_12', $metadata['tokenPrefix']);
        self::assertSame('tok-12', $metadata['token_id']);
        self::assertSame('10.0.0.5', $metadata['ip']);

        self::assertIsArray($metadata['items']);
        self::assertIsArray($metadata['items'][0]);
        self::assertSame('[REDACTED]', $metadata['items'][0]['secret']);
        self::assertSame('safe', $metadata['items'][0]['label']);

        self::assertIsArray($metadata['nested']);
        self::assertSame('[REDACTED]', $metadata['nested']['clientSecret']);
        self::assertSame('[REDACTED]', $metadata['nested']['access_token']);
        self::assertSame('[REDACTED]', $metadata['nested']['Authorization']);
        self::assertSame('[REDACTED]', $metadata['nested']['newPassword']);
        self::assertSame('ok', $metadata['nested']['safeKey']);

        // Confirm raw stored row contains none of the secret values
        $rawRow = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AUDIT_LOG)
            ->where('id', '=', 'aud-redact')
            ->first();
        self::assertNotNull($rawRow);
        $rawJson = $rawRow['metadata'];
        self::assertIsString($rawJson);
        self::assertStringNotContainsString('plain-pw-1', $rawJson);
        self::assertStringNotContainsString('plain-pw-2', $rawJson);
        self::assertStringNotContainsString('phm_agent_supersecret', $rawJson);
        self::assertStringNotContainsString('top-secret', $rawJson);
        self::assertStringNotContainsString('nested-secret', $rawJson);
        self::assertStringNotContainsString('nested-token', $rawJson);
        self::assertStringNotContainsString('nested-auth', $rawJson);
        self::assertStringNotContainsString('nested-pw', $rawJson);
    }

    public function testHandlesNumericStringTopLevelMetadataKeysWithoutTypeErrorAndRedactsNestedSecrets(): void
    {
        $now = new DateTimeImmutable('2026-11-27T12:00:00+00:00', new DateTimeZone('UTC'));

        $decoded = json_decode(
            '{"0":"value","42":{"password":"secret"},"100":{"nested":{"token":"raw-tok","safe":"ok"}}}',
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        self::assertIsArray($decoded);
        /** @var array<string, mixed> $metadata */
        $metadata = $decoded;

        $this->logger->append(new AuditRecord(
            id: 'aud-numeric-keys',
            occurredAt: $now,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: null,
            operation: 'auth.attempt',
            target: null,
            dryRun: false,
            success: true,
            metadata: $metadata,
        ));

        $records = $this->logger->recent();
        self::assertCount(1, $records);

        self::assertSame([
            0 => 'value',
            42 => ['password' => '[REDACTED]'],
            100 => [
                'nested' => [
                    'token' => '[REDACTED]',
                    'safe' => 'ok',
                ],
            ],
        ], $records[0]->metadata);

        $rawRow = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AUDIT_LOG)
            ->where('id', '=', 'aud-numeric-keys')
            ->first();
        self::assertNotNull($rawRow);
        $rawJson = $rawRow['metadata'];
        self::assertIsString($rawJson);
        self::assertStringNotContainsString('secret', $rawJson);
        self::assertStringNotContainsString('raw-tok', $rawJson);
    }

    public function testRecentRejectsNegativeLimit(): void
    {
        $this->expectException(UserException::class);
        $this->logger->recent(limit: -1);
    }
}
