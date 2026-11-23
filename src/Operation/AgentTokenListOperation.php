<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Model\AgentToken;

final readonly class AgentTokenListOperation implements OperationInterface
{
    public const string NAME = 'agent_token.list';

    public function __construct(
        private AgentTokenRepositoryInterface $tokens,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'List issued AI agent tokens (metadata only; never includes hashes or secrets).',
            inputSchema: OperationSupport::paginationInputSchema(),
            outputSchema: OperationSupport::listOutputSchema('tokens'),
            requiredPermissions: ['agent_token.read'],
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
        $records = $this->tokens->list($pagination['limit'], $pagination['offset']);

        $items = array_map(
            static fn(AgentToken $token): array => $token->toArray(),
            $records,
        );

        return new OperationResult(
            data: [
                'tokens' => $items,
                'count' => count($items),
                'limit' => $pagination['limit'],
                'offset' => $pagination['offset'],
            ],
            dryRun: false,
        );
    }
}
