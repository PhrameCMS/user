<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use DateTimeInterface;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\AuditRepositoryInterface;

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
            description: 'Query recent immutable audit log records.',
            inputSchema: [
                'type' => 'object',
                'properties' => [
                    'limit' => ['type' => 'integer', 'minimum' => 0, 'maximum' => OperationSupport::MAX_LIMIT],
                    'actor_id' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 191],
                    'operation' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 191],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['records', 'count', 'limit'],
                'properties' => [
                    'records' => ['type' => 'array'],
                    'count' => ['type' => 'integer'],
                    'limit' => ['type' => 'integer'],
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
        $operation = OperationSupport::optionalNonEmptyString($input, 'operation');

        $records = $this->audits->recent($pagination['limit'], $actorId, $operation);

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
            $records,
        );

        return new OperationResult(
            data: [
                'records' => $items,
                'count' => count($items),
                'limit' => $pagination['limit'],
            ],
            dryRun: false,
        );
    }
}
