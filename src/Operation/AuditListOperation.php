<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use DateTimeInterface;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Model\AuditQuery;

final readonly class AuditListOperation implements OperationInterface
{
    public const string NAME = 'audit.list';

    public function __construct(
        private AuditRepositoryInterface $audits,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Query immutable audit log records with optional server-side filters and offset pagination.',
            inputSchema: [
                'type' => 'object',
                'properties' => [
                    'limit' => ['type' => 'integer', 'minimum' => 0, 'maximum' => OperationSupport::MAX_LIMIT],
                    'offset' => ['type' => 'integer', 'minimum' => 0],
                    'actor_id' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 191],
                    'actor_type' => [
                        'type' => ['string', 'null'],
                        'enum' => [ActorType::Human->value, ActorType::Agent->value, ActorType::System->value, null],
                    ],
                    'operation' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 191],
                    'success' => ['type' => ['boolean', 'null']],
                    'correlation_id' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 191],
                    'exclude_operations' => [
                        'type' => ['array', 'null'],
                        'items' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 191],
                    ],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['records', 'count', 'total', 'limit', 'offset'],
                'properties' => [
                    'records' => ['type' => 'array'],
                    'count' => ['type' => 'integer'],
                    'total' => ['type' => 'integer'],
                    'limit' => ['type' => 'integer'],
                    'offset' => ['type' => 'integer'],
                ],
            ],
            requiredPermissions: ['audit.read'],
            mutatesState: false,
            supportsDryRun: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $pagination = OperationSupport::extractPagination($input);
        $actorId = OperationSupport::optionalNonEmptyString($input, 'actor_id');
        $actorType = self::optionalActorType($input);
        $operation = OperationSupport::optionalNonEmptyString($input, 'operation');
        $success = self::optionalBool($input, 'success');
        $correlationId = OperationSupport::optionalNonEmptyString($input, 'correlation_id');
        $excludeOperations = self::optionalStringList($input, 'exclude_operations');

        $result = $this->audits->query(new AuditQuery(
            limit: $pagination['limit'],
            offset: $pagination['offset'],
            actorId: $actorId,
            actorType: $actorType,
            operation: $operation,
            success: $success,
            correlationId: $correlationId,
            excludeOperations: $excludeOperations,
        ));

        $items = array_map(
            static fn(AuditRecord $record): array => [
                'id' => $record->id,
                'occurred_at' => $record->occurredAt->format(DateTimeInterface::ATOM),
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
                'metadata' => $record->metadata,
            ],
            $result->records,
        );

        return new OperationResult(
            data: [
                'records' => $items,
                'count' => count($items),
                'total' => $result->total,
                'limit' => $result->limit,
                'offset' => $result->offset,
            ],
            dryRun: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    private static function optionalActorType(array $input): ?ActorType
    {
        if (!array_key_exists('actor_type', $input) || $input['actor_type'] === null) {
            return null;
        }

        $raw = $input['actor_type'];
        if (!is_string($raw)) {
            throw OperationSupport::validationError(
                '/actor_type',
                'Field "actor_type" must be one of: human, agent, system, or null.',
                'type',
            );
        }

        $parsed = ActorType::tryFrom($raw);
        if ($parsed === null) {
            throw OperationSupport::validationError(
                '/actor_type',
                sprintf('Field "actor_type" must be one of: human, agent, system; got "%s".', $raw),
                'enum',
            );
        }

        return $parsed;
    }

    /**
     * @param array<string, mixed> $input
     */
    private static function optionalBool(array $input, string $key): ?bool
    {
        if (!array_key_exists($key, $input) || $input[$key] === null) {
            return null;
        }

        if (!is_bool($input[$key])) {
            throw OperationSupport::validationError(
                '/' . $key,
                sprintf('Field "%s" must be a boolean or null.', $key),
                'type',
            );
        }

        return $input[$key];
    }

    /**
     * @param array<string, mixed> $input
     *
     * @return list<string>
     */
    private static function optionalStringList(array $input, string $key): array
    {
        if (!array_key_exists($key, $input) || $input[$key] === null) {
            return [];
        }

        return OperationSupport::extractStringList($input, $key);
    }
}
