<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Security\AgentTokenManager;
use Psr\Clock\ClockInterface;

final readonly class AgentTokenRevokeOperation implements OperationInterface
{
    public const string NAME = 'agent_token.revoke';

    private ClockInterface $clock;

    public function __construct(
        private AgentTokenManager $tokenManager,
        private AgentTokenRepositoryInterface $tokens,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Revoke an existing AI agent bearer token.',
            inputSchema: [
                'type' => 'object',
                'required' => ['token_id'],
                'properties' => [
                    'token_id' => OperationSupport::idSchema(),
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['token', 'revoked'],
                'properties' => [
                    'token' => ['type' => 'object'],
                    'revoked' => ['type' => 'boolean'],
                ],
            ],
            requiredPermissions: ['agent_token.write'],
            mutatesState: true,
            supportsDryRun: true,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $tokenId = OperationSupport::requireNonEmptyString($input, 'token_id');
        $token = $this->tokens->findById($tokenId);

        if ($token === null) {
            throw new ResourceNotFoundException(sprintf('Agent token "%s" was not found.', $tokenId));
        }

        $beforeArray = $token->toArray();
        $alreadyRevoked = $token->revokedAt !== null;

        if (!$context->dryRun && !$alreadyRevoked) {
            $this->tokenManager->revoke($tokenId);
            $afterToken = $this->tokens->findById($tokenId) ?? new AgentToken(
                id: $token->id,
                name: $token->name,
                tokenPrefix: $token->tokenPrefix,
                scopes: $token->scopes,
                onBehalfOf: $token->onBehalfOf,
                expiresAt: $token->expiresAt,
                revokedAt: $this->clock->now(),
                lastUsedAt: $token->lastUsedAt,
                createdAt: $token->createdAt,
            );
        } else {
            $afterToken = new AgentToken(
                id: $token->id,
                name: $token->name,
                tokenPrefix: $token->tokenPrefix,
                scopes: $token->scopes,
                onBehalfOf: $token->onBehalfOf,
                expiresAt: $token->expiresAt,
                revokedAt: $token->revokedAt ?? $this->clock->now(),
                lastUsedAt: $token->lastUsedAt,
                createdAt: $token->createdAt,
            );
        }

        $afterArray = $afterToken->toArray();

        return new OperationResult(
            data: [
                'token' => $afterArray,
                'revoked' => !$context->dryRun && !$alreadyRevoked,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => $beforeArray,
                'after' => $afterArray,
            ],
            target: 'agent_token:' . $token->id,
            beforeHash: OperationSupport::hashPayload($beforeArray),
            afterHash: OperationSupport::hashPayload($afterArray),
        );
    }
}
