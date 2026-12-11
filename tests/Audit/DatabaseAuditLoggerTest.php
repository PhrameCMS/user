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
use PhrameCms\User\Model\AuditQuery;
use PhrameCms\User\Model\AuditQueryResult;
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
                    ['password' => 'list-pw-2', 'label' => 'second'],
                ],
                'nested' => [
                    'deep' => [
                        'innerToken' => 'deep-nested-token',
                        'safeInner' => 'ok-inner',
                    ],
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
        self::assertIsArray($metadata['items'][1]);
        self::assertSame('[REDACTED]', $metadata['items'][1]['password']);
        self::assertSame('second', $metadata['items'][1]['label']);

        self::assertIsArray($metadata['nested']);
        self::assertIsArray($metadata['nested']['deep']);
        self::assertSame('[REDACTED]', $metadata['nested']['deep']['innerToken']);
        self::assertSame('ok-inner', $metadata['nested']['deep']['safeInner']);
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
        self::assertStringNotContainsString('list-secret', $rawJson);
        self::assertStringNotContainsString('list-pw-2', $rawJson);
        self::assertStringNotContainsString('deep-nested-token', $rawJson);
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

    public function testAuditQueryAndResultValidation(): void
    {
        $query = new AuditQuery(excludeOperations: ['config.get', 'config.get', 'user.list']);
        self::assertSame(['config.get', 'user.list'], $query->excludeOperations);
        self::assertSame(50, $query->limit);
        self::assertSame(0, $query->offset);

        $invalidConstructors = [
            static fn(): AuditQuery => new AuditQuery(limit: -1),
            static fn(): AuditQuery => new AuditQuery(offset: -1),
            static fn(): AuditQuery => new AuditQuery(excludeOperations: ['']),
            static fn(): AuditQuery => new AuditQuery(excludeOperations: ['   ']),
            static fn(): AuditQueryResult => new AuditQueryResult([], total: -1, limit: 10, offset: 0),
            static fn(): AuditQueryResult => new AuditQueryResult([], total: 0, limit: -1, offset: 0),
            static fn(): AuditQueryResult => new AuditQueryResult([], total: 0, limit: 10, offset: -1),
        ];

        foreach ($invalidConstructors as $factory) {
            try {
                $factory();
                self::fail('Expected UserException for invalid AuditQuery/AuditQueryResult argument.');
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testQueryFiltersPaginationTotalAndNoiseExclusion(): void
    {
        $base = new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC'));

        $this->logger->append(new AuditRecord(
            id: 'aud-h-ok',
            occurredAt: $base,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: 'sess-1',
            operation: 'config.get',
            target: 'site.settings',
            dryRun: false,
            success: true,
            correlationId: 'corr-req-1',
        ));
        $this->logger->append(new AuditRecord(
            id: 'aud-h-fail',
            occurredAt: $base->modify('+1 minute'),
            actorId: 'usr-2',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: 'sess-2',
            operation: 'user.create',
            target: null,
            dryRun: false,
            success: false,
            correlationId: 'corr-req-2',
        ));
        $this->logger->append(new AuditRecord(
            id: 'aud-a-ok',
            occurredAt: $base->modify('+2 minutes'),
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'entity.create',
            target: 'node-1',
            dryRun: false,
            success: true,
            correlationId: 'corr-req-1',
        ));
        $this->logger->append(new AuditRecord(
            id: 'aud-a-fail',
            occurredAt: $base->modify('+3 minutes'),
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'role.create',
            target: null,
            dryRun: false,
            success: false,
            correlationId: 'corr-req-3',
        ));
        $this->logger->append(new AuditRecord(
            id: 'aud-s-ok',
            occurredAt: $base->modify('+4 minutes'),
            actorId: 'system',
            actorType: ActorType::System,
            onBehalfOf: null,
            sessionId: null,
            operation: 'user.list',
            target: null,
            dryRun: false,
            success: true,
            correlationId: null,
        ));

        // Filter by actorType
        $agents = $this->logger->query(new AuditQuery(actorType: ActorType::Agent));
        self::assertSame(2, $agents->total);
        self::assertSame(['aud-a-fail', 'aud-a-ok'], array_map(static fn(AuditRecord $r): string => $r->id, $agents->records));

        $systems = $this->logger->query(new AuditQuery(actorType: ActorType::System));
        self::assertSame(1, $systems->total);
        self::assertSame(['aud-s-ok'], array_map(static fn(AuditRecord $r): string => $r->id, $systems->records));

        // Filter by success
        $denied = $this->logger->query(new AuditQuery(success: false));
        self::assertSame(2, $denied->total);
        self::assertSame(['aud-a-fail', 'aud-h-fail'], array_map(static fn(AuditRecord $r): string => $r->id, $denied->records));

        $succeeded = $this->logger->query(new AuditQuery(success: true));
        self::assertSame(3, $succeeded->total);
        self::assertSame(['aud-s-ok', 'aud-a-ok', 'aud-h-ok'], array_map(static fn(AuditRecord $r): string => $r->id, $succeeded->records));

        // Filter by correlationId
        $byCorr = $this->logger->query(new AuditQuery(correlationId: 'corr-req-1'));
        self::assertSame(2, $byCorr->total);
        self::assertSame(['aud-a-ok', 'aud-h-ok'], array_map(static fn(AuditRecord $r): string => $r->id, $byCorr->records));

        // Filter by excludeOperations
        $denoised = $this->logger->query(new AuditQuery(excludeOperations: ['config.get', 'user.list']));
        self::assertSame(3, $denoised->total);
        self::assertSame(['aud-a-fail', 'aud-a-ok', 'aud-h-fail'], array_map(static fn(AuditRecord $r): string => $r->id, $denoised->records));

        // Combined filters
        $combined = $this->logger->query(new AuditQuery(
            actorId: 'tok-1',
            actorType: ActorType::Agent,
            success: false,
            correlationId: 'corr-req-3',
            excludeOperations: ['config.get'],
        ));
        self::assertSame(1, $combined->total);
        self::assertSame(['aud-a-fail'], array_map(static fn(AuditRecord $r): string => $r->id, $combined->records));

        // Pagination with limit, offset, total, and limit = 0
        $page1 = $this->logger->query(new AuditQuery(limit: 2, offset: 0));
        self::assertSame(5, $page1->total);
        self::assertSame(2, $page1->limit);
        self::assertSame(0, $page1->offset);
        self::assertSame(['aud-s-ok', 'aud-a-fail'], array_map(static fn(AuditRecord $r): string => $r->id, $page1->records));

        $page2 = $this->logger->query(new AuditQuery(limit: 2, offset: 2));
        self::assertSame(5, $page2->total);
        self::assertSame(2, $page2->limit);
        self::assertSame(2, $page2->offset);
        self::assertSame(['aud-a-ok', 'aud-h-fail'], array_map(static fn(AuditRecord $r): string => $r->id, $page2->records));

        $pagePastEnd = $this->logger->query(new AuditQuery(limit: 2, offset: 10));
        self::assertSame(5, $pagePastEnd->total);
        self::assertSame([], $pagePastEnd->records);

        $countOnly = $this->logger->query(new AuditQuery(limit: 0, offset: 1, actorType: ActorType::Agent));
        self::assertSame(2, $countOnly->total);
        self::assertSame(0, $countOnly->limit);
        self::assertSame(1, $countOnly->offset);
        self::assertSame([], $countOnly->records);
    }

    public function testServerSideFiltersPreventReadNoiseCrowdingOutAgentMutations(): void
    {
        $base = new DateTimeImmutable('2026-12-07T08:00:00+00:00', new DateTimeZone('UTC'));

        $this->logger->append(new AuditRecord(
            id: 'aud-old-agent',
            occurredAt: $base,
            actorId: 'tok-agent',
            actorType: ActorType::Agent,
            onBehalfOf: 'usr-1',
            sessionId: 'mcp-1',
            operation: 'entity.create',
            target: 'node-42',
            dryRun: false,
            success: true,
        ));

        for ($i = 1; $i <= 210; $i++) {
            $this->logger->append(new AuditRecord(
                id: 'aud-read-' . $i,
                occurredAt: $base->modify(sprintf('+%d seconds', $i)),
                actorId: 'usr-admin',
                actorType: ActorType::Human,
                onBehalfOf: null,
                sessionId: 'sess-admin',
                operation: $i % 2 === 0 ? 'config.get' : 'user.list',
                target: null,
                dryRun: false,
                success: true,
            ));
        }

        // Unfiltered 200-row window would miss the older agent mutation, but server-side filtering finds it directly
        $agentResult = $this->logger->query(new AuditQuery(limit: 10, actorType: ActorType::Agent));
        self::assertSame(1, $agentResult->total);
        self::assertSame(['aud-old-agent'], array_map(static fn(AuditRecord $r): string => $r->id, $agentResult->records));

        $denoisedResult = $this->logger->query(new AuditQuery(limit: 10, excludeOperations: ['config.get', 'user.list']));
        self::assertSame(1, $denoisedResult->total);
        self::assertSame(['aud-old-agent'], array_map(static fn(AuditRecord $r): string => $r->id, $denoisedResult->records));
    }

    public function testAppendSubstitutesInvalidUtf8BytesInMetadataAndPreservesRedaction(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));

        $this->logger->append(new AuditRecord(
            id: 'aud-invalid-utf8',
            occurredAt: $now,
            actorId: 'usr-1',
            actorType: ActorType::Human,
            onBehalfOf: null,
            sessionId: null,
            operation: 'user.update',
            target: null,
            dryRun: false,
            success: false,
            metadata: [
                'error' => "User \"\xFF\xFE\" was not found.",
                'password' => "secret-\xFF-pw",
            ],
        ));

        $records = $this->logger->recent(limit: 5, operation: 'user.update');
        self::assertCount(1, $records);
        self::assertSame('aud-invalid-utf8', $records[0]->id);
        self::assertSame('[REDACTED]', $records[0]->metadata['password']);
        self::assertIsString($records[0]->metadata['error']);
        self::assertStringContainsString("\u{FFFD}", $records[0]->metadata['error']);
    }
}
