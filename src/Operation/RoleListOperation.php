<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Model\Role;

final readonly class RoleListOperation implements OperationInterface
{
    public const string NAME = 'role.list';

    public function __construct(
        private RoleRepositoryInterface $roles,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'List RBAC roles with pagination.',
            inputSchema: OperationSupport::paginationInputSchema(),
            outputSchema: OperationSupport::listOutputSchema('roles'),
            requiredPermissions: ['role.read'],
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
        $records = $this->roles->list($pagination['limit'], $pagination['offset']);

        $items = array_map(
            static fn(Role $role): array => $role->toArray(),
            $records,
        );

        return new OperationResult(
            data: [
                'roles' => $items,
                'count' => count($items),
                'limit' => $pagination['limit'],
                'offset' => $pagination['offset'],
            ],
            dryRun: false,
        );
    }
}
