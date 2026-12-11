<?php

declare(strict_types=1);

namespace PhrameCms\User\Audit;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Contract\QueryBuilderInterface;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AuditQuery;
use PhrameCms\User\Model\AuditQueryResult;
use PhrameCms\User\Schema\UserSchemaInstaller;

final readonly class DatabaseAuditLogger implements AuditLoggerInterface, AuditRepositoryInterface
{
    private const string REDACTED_VALUE = '[REDACTED]';

    /** @var list<string> */
    private const array SAFE_TOKEN_KEYS = [
        'token_id',
        'tokenid',
        'token_prefix',
        'tokenprefix',
    ];

    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    public function record(AuditRecord $record): void
    {
        $this->append($record);
    }

    public function append(AuditRecord $record): void
    {
        $sanitizedMetadata = self::redactMetadata($record->metadata);

        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AUDIT_LOG)
            ->insert([
                'id' => $record->id,
                'occurred_at' => self::formatDateTime($record->occurredAt),
                'actor_id' => $record->actorId,
                'actor_type' => $record->actorType->value,
                'on_behalf_of' => $record->onBehalfOf,
                'session_id' => $record->sessionId,
                'operation' => $record->operation,
                'target' => $record->target,
                'dry_run' => $record->dryRun,
                'success' => $record->success,
                'before_hash' => $record->beforeHash,
                'after_hash' => $record->afterHash,
                'correlation_id' => $record->correlationId,
                'metadata' => json_encode($sanitizedMetadata, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE),
            ]);
    }

    /**
     * @return list<AuditRecord>
     * @throws UserException
     */
    public function recent(int $limit = 50, ?string $actorId = null, ?string $operation = null): array
    {
        if ($limit < 0) {
            throw new UserException('Audit log limit must be a non-negative integer.');
        }

        if ($limit === 0) {
            return [];
        }

        return $this->query(new AuditQuery(
            limit: $limit,
            actorId: $actorId,
            operation: $operation,
        ))->records;
    }

    /**
     * @throws UserException
     */
    public function query(AuditQuery $query): AuditQueryResult
    {
        $total = $this->buildFilteredQuery($query)->count();

        if ($query->limit === 0) {
            return new AuditQueryResult(
                records: [],
                total: $total,
                limit: 0,
                offset: $query->offset,
            );
        }

        $rows = $this->buildFilteredQuery($query)
            ->orderBy('occurred_at', 'DESC')
            ->orderBy('seq', 'DESC')
            ->limit($query->limit)
            ->offset($query->offset)
            ->get();

        $records = [];
        foreach ($rows as $row) {
            $records[] = $this->hydrateRecord($row);
        }

        return new AuditQueryResult(
            records: $records,
            total: $total,
            limit: $query->limit,
            offset: $query->offset,
        );
    }

    private function buildFilteredQuery(AuditQuery $query): QueryBuilderInterface
    {
        $builder = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AUDIT_LOG);

        if ($query->actorId !== null) {
            $builder->andWhere('actor_id', '=', $query->actorId);
        }

        if ($query->actorType !== null) {
            $builder->andWhere('actor_type', '=', $query->actorType->value);
        }

        if ($query->operation !== null) {
            $builder->andWhere('operation', '=', $query->operation);
        }

        if ($query->success !== null) {
            $builder->andWhere('success', '=', $query->success);
        }

        if ($query->correlationId !== null) {
            $builder->andWhere('correlation_id', '=', $query->correlationId);
        }

        foreach ($query->excludeOperations as $excludedOperation) {
            $builder->andWhere('operation', '!=', $excludedOperation);
        }

        return $builder;
    }

    /**
     * @param array<array-key, mixed> $metadata
     * @return array<array-key, mixed>
     */
    private static function redactMetadata(array $metadata): array
    {
        $sanitized = [];

        foreach ($metadata as $key => $value) {
            if (is_string($key) && self::isSensitiveKey($key)) {
                $sanitized[$key] = self::REDACTED_VALUE;
                continue;
            }

            if (is_array($value)) {
                $sanitized[$key] = self::redactNestedValue($value);
                continue;
            }

            $sanitized[$key] = $value;
        }

        return $sanitized;
    }

    /**
     * @param array<array-key, mixed> $value
     * @return array<array-key, mixed>
     */
    private static function redactNestedValue(array $value): array
    {
        $sanitized = [];

        foreach ($value as $key => $item) {
            if (is_string($key) && self::isSensitiveKey($key)) {
                $sanitized[$key] = self::REDACTED_VALUE;
                continue;
            }

            if (is_array($item)) {
                $sanitized[$key] = self::redactNestedValue($item);
                continue;
            }

            $sanitized[$key] = $item;
        }

        return $sanitized;
    }

    private static function isSensitiveKey(string $key): bool
    {
        $lower = strtolower($key);

        if (
            str_contains($lower, 'password')
            || str_contains($lower, 'secret')
            || str_contains($lower, 'authorization')
        ) {
            return true;
        }

        if (str_contains($lower, 'token') && !in_array($lower, self::SAFE_TOKEN_KEYS, true)) {
            return true;
        }

        return false;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private function hydrateRecord(array $row): AuditRecord
    {
        $rawMetadata = self::requireString($row, 'metadata');
        $decoded = json_decode($rawMetadata, true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($decoded)) {
            throw new UserException('Audit metadata column must decode to a JSON object.');
        }

        /** @var array<string, mixed> $metadata */
        $metadata = [];
        foreach ($decoded as $key => $value) {
            $metadata[(string) $key] = $value;
        }

        $actorTypeValue = self::requireString($row, 'actor_type');
        $actorType = ActorType::tryFrom($actorTypeValue);

        if ($actorType === null) {
            throw new UserException(sprintf('Unknown audit actor type "%s".', $actorTypeValue));
        }

        return new AuditRecord(
            id: self::requireString($row, 'id'),
            occurredAt: self::parseDateTime(self::requireString($row, 'occurred_at')),
            actorId: self::requireString($row, 'actor_id'),
            actorType: $actorType,
            onBehalfOf: self::optionalString($row, 'on_behalf_of'),
            sessionId: self::optionalString($row, 'session_id'),
            operation: self::requireString($row, 'operation'),
            target: self::optionalString($row, 'target'),
            dryRun: self::requireBool($row, 'dry_run'),
            success: self::requireBool($row, 'success'),
            beforeHash: self::optionalString($row, 'before_hash'),
            afterHash: self::optionalString($row, 'after_hash'),
            correlationId: self::optionalString($row, 'correlation_id'),
            metadata: $metadata,
        );
    }

    private static function formatDateTime(DateTimeImmutable $value): string
    {
        return $value->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private static function parseDateTime(string $value): DateTimeImmutable
    {
        $utc = new DateTimeZone('UTC');
        $parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, $utc);

        if ($parsed !== false) {
            return $parsed;
        }

        return new DateTimeImmutable($value, $utc);
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function requireString(array $row, string $column): string
    {
        $value = $row[$column] ?? null;

        if (!is_string($value)) {
            throw new UserException(sprintf(
                'Expected string column "%s", got "%s".',
                $column,
                get_debug_type($value),
            ));
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function optionalString(array $row, string $column): ?string
    {
        $value = $row[$column] ?? null;

        if ($value === null) {
            return null;
        }

        if (!is_string($value)) {
            throw new UserException(sprintf(
                'Expected nullable string column "%s", got "%s".',
                $column,
                get_debug_type($value),
            ));
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function requireBool(array $row, string $column): bool
    {
        $value = $row[$column] ?? null;

        if (is_bool($value)) {
            return $value;
        }

        if ($value === 1 || $value === '1') {
            return true;
        }

        if ($value === 0 || $value === '0') {
            return false;
        }

        throw new UserException(sprintf(
            'Expected boolean column "%s", got "%s".',
            $column,
            get_debug_type($value),
        ));
    }
}
