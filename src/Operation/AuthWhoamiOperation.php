<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Security\ActorAuthorizationResolver;

final readonly class AuthWhoamiOperation implements OperationInterface
{
    public const string NAME = 'auth.whoami';

    public function __construct(
        private RoleRepositoryInterface $roles,
        private ?UserRepositoryInterface $users = null,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Return the currently authenticated PhrameCMS actor identity, type, scopes, roles, and effective permissions (useful to verify access and connectivity).',
            inputSchema: [
                'type' => 'object',
                'properties' => [],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => [
                    'actor_id',
                    'actor_type',
                    'display_label',
                    'on_behalf_of',
                    'scopes',
                    'roles',
                    'effective_permissions',
                ],
                'properties' => [
                    'actor_id' => ['type' => 'string'],
                    'actor_type' => [
                        'type' => 'string',
                        'enum' => [
                            ActorType::Human->value,
                            ActorType::Agent->value,
                            ActorType::System->value,
                        ],
                    ],
                    'display_label' => ['type' => 'string'],
                    'on_behalf_of' => ['type' => ['string', 'null']],
                    'scopes' => [
                        'type' => 'array',
                        'items' => ['type' => 'string'],
                    ],
                    'roles' => [
                        'type' => 'array',
                        'items' => ['type' => 'string'],
                    ],
                    'effective_permissions' => [
                        'type' => 'array',
                        'items' => ['type' => 'string'],
                    ],
                ],
                'additionalProperties' => false,
            ],
            requiredPermissions: [],
            mutatesState: false,
            supportsDryRun: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     *
     * @throws AuthorizationException
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $actor = $context->actor;
        $displayLabel = $actor instanceof DisplayableInterface
            ? $actor->displayLabel()
            : $actor->id();

        $resolved = ActorAuthorizationResolver::resolve(
            actor: $actor,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
        );

        return new OperationResult(
            data: [
                'actor_id' => $actor->id(),
                'actor_type' => $actor->type()->value,
                'display_label' => $displayLabel,
                'on_behalf_of' => $actor->onBehalfOf(),
                'scopes' => $actor->scopes(),
                'roles' => $resolved['roles'],
                'effective_permissions' => $resolved['permissions'],
            ],
            dryRun: false,
        );
    }
}
