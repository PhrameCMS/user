<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Security\AuthenticatedActor;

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

        $resolved = match ($actor->type()) {
            ActorType::Agent, ActorType::System => [
                'roles' => [],
                'effective_permissions' => array_values(array_unique($actor->scopes())),
            ],
            ActorType::Human => $this->resolveHumanAuthorization($actor),
        };

        return new OperationResult(
            data: [
                'actor_id' => $actor->id(),
                'actor_type' => $actor->type()->value,
                'display_label' => $displayLabel,
                'on_behalf_of' => $actor->onBehalfOf(),
                'scopes' => $actor->scopes(),
                'roles' => $resolved['roles'],
                'effective_permissions' => $resolved['effective_permissions'],
            ],
            dryRun: false,
        );
    }

    /**
     * @return array{roles: list<string>, effective_permissions: list<string>}
     *
     * @throws AuthorizationException
     */
    private function resolveHumanAuthorization(ActorInterface $actor): array
    {
        $roleIds = $actor instanceof AuthenticatedActor ? $actor->roleIds() : [];

        if ($this->users !== null) {
            $user = $this->users->findById($actor->id());
            if ($user !== null) {
                if (!$user->active) {
                    throw AuthorizationException::denied(
                        actorId: $actor->id(),
                        operation: self::NAME,
                        requiredPermissions: [],
                        reason: 'User account is inactive.',
                    );
                }

                if ($roleIds === []) {
                    $roleIds = $user->roleIds;
                }
            }
        }

        $resolvedRoleIds = array_values(array_unique($roleIds));

        $granted = [];
        foreach ($resolvedRoleIds as $roleId) {
            $role = $this->roles->findById($roleId);
            if ($role === null) {
                continue;
            }

            foreach ($role->permissions as $permission) {
                $granted[] = $permission;
            }
        }

        foreach ($actor->scopes() as $scope) {
            $granted[] = $scope;
        }

        return [
            'roles' => $resolvedRoleIds,
            'effective_permissions' => array_values(array_unique($granted)),
        ];
    }
}
