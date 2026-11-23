<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\User;

final readonly class UserListOperation implements OperationInterface
{
    public const string NAME = 'user.list';

    public function __construct(
        private UserRepositoryInterface $users,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'List user accounts with pagination.',
            inputSchema: OperationSupport::paginationInputSchema(),
            outputSchema: OperationSupport::listOutputSchema('users'),
            requiredPermissions: ['user.read'],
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
        $records = $this->users->list($pagination['limit'], $pagination['offset']);

        $items = array_map(
            static fn(User $user): array => $user->toArray(),
            $records,
        );

        return new OperationResult(
            data: [
                'users' => $items,
                'count' => count($items),
                'limit' => $pagination['limit'],
                'offset' => $pagination['offset'],
            ],
            dryRun: false,
        );
    }
}
