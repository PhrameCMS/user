<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\AgentTokenManager;
use Psr\Clock\ClockInterface;
use Throwable;

final readonly class AgentTokenCreateOperation implements OperationInterface
{
    public const string NAME = 'agent_token.create';

    private ClockInterface $clock;

    public function __construct(
        private AgentTokenManager $tokenManager,
        private AgentTokenRepositoryInterface $tokens,
        private RoleRepositoryInterface $roles,
        private UserRepositoryInterface $users,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Issue a scoped AI agent bearer token (plaintext_token is returned once on live execution).',
            inputSchema: [
                'type' => 'object',
                'required' => ['name', 'scopes'],
                'properties' => [
                    'id' => OperationSupport::idSchema(),
                    'name' => OperationSupport::labelSchema(),
                    'scopes' => [
                        'type' => 'array',
                        'items' => ['type' => 'string', 'minLength' => 1],
                    ],
                    'on_behalf_of' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 64],
                    'expires_at' => ['type' => ['string', 'null'], 'minLength' => 1],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['token', 'issued'],
                'properties' => [
                    'token' => ['type' => 'object'],
                    'plaintext_token' => ['type' => 'string'],
                    'issued' => ['type' => 'boolean'],
                ],
            ],
            requiredPermissions: ['agent_token.write'],
            mutatesState: true,
            supportsDryRun: true,
            supportsProposals: false,
            supportsIdempotencyReplay: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $name = trim(OperationSupport::requireNonEmptyString($input, 'name'));
        $scopes = OperationSupport::extractPermissionList($input, 'scopes', required: true);
        $explicitId = OperationSupport::optionalNonEmptyString($input, 'id');
        $onBehalfOf = OperationSupport::optionalNonEmptyString($input, 'on_behalf_of');
        $rawExpiresAt = OperationSupport::optionalNonEmptyString($input, 'expires_at');

        $expiresAt = null;
        if ($rawExpiresAt !== null) {
            try {
                $expiresAt = (new DateTimeImmutable($rawExpiresAt))->setTimezone(new DateTimeZone('UTC'));
            } catch (Throwable) {
                throw OperationSupport::validationError(
                    '/expires_at',
                    'Field "expires_at" must be a valid ISO-8601 date/time string.',
                    'format',
                );
            }
        }

        ActorAuthorizationResolver::assertActorCoversPermissions(
            actor: $context->actor,
            requestedPermissions: $scopes,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['agent_token.write'],
        );

        if ($explicitId !== null && $this->tokens->findById($explicitId) !== null) {
            throw new ResourceConflictException(sprintf('An agent token with id "%s" already exists.', $explicitId));
        }

        if ($context->dryRun) {
            $previewToken = new AgentToken(
                id: $explicitId ?? 'tok_preview',
                name: $name,
                tokenPrefix: AgentTokenManager::TOKEN_PREFIX . '...',
                scopes: $scopes,
                onBehalfOf: $onBehalfOf,
                expiresAt: $expiresAt,
                revokedAt: null,
                lastUsedAt: null,
                createdAt: $this->clock->now(),
            );

            $previewArray = $previewToken->toArray();

            return new OperationResult(
                data: [
                    'token' => $previewArray,
                    'issued' => false,
                ],
                dryRun: true,
                diff: [
                    'before' => null,
                    'after' => $previewArray,
                ],
                target: 'agent_token:' . $previewToken->id,
                beforeHash: null,
                afterHash: OperationSupport::hashPayload($previewArray),
            );
        }

        $issued = $this->tokenManager->issue(
            name: $name,
            scopes: $scopes,
            onBehalfOf: $onBehalfOf,
            expiresAt: $expiresAt,
            id: $explicitId,
        );

        $tokenArray = $issued->token->toArray();

        return new OperationResult(
            data: [
                'token' => $tokenArray,
                'plaintext_token' => $issued->plaintextToken,
                'issued' => true,
            ],
            dryRun: false,
            diff: [
                'before' => null,
                'after' => $tokenArray,
            ],
            target: 'agent_token:' . $issued->token->id,
            beforeHash: null,
            afterHash: OperationSupport::hashPayload($tokenArray),
        );
    }
}
