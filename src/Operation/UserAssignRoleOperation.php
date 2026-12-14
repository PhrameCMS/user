<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\AuthenticatedActor;

final readonly class UserAssignRoleOperation implements OperationInterface
{
    public const string NAME = 'user.assign_role';

    public function __construct(
        private UserRepositoryInterface $users,
        private RoleRepositoryInterface $roles,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Assign an RBAC role to an existing user.',
            inputSchema: [
                'type' => 'object',
                'required' => ['user_id', 'role_id'],
                'properties' => [
                    'user_id' => OperationSupport::idSchema(),
                    'role_id' => OperationSupport::idSchema(),
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['user_id', 'role_id', 'role_ids', 'assigned'],
                'properties' => [
                    'user_id' => ['type' => 'string'],
                    'role_id' => ['type' => 'string'],
                    'role_ids' => ['type' => 'array'],
                    'assigned' => ['type' => 'boolean'],
                ],
            ],
            requiredPermissions: ['user.admin'],
            mutatesState: true,
            supportsDryRun: true,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $userId = OperationSupport::requireNonEmptyString($input, 'user_id');
        $roleId = OperationSupport::requireNonEmptyString($input, 'role_id');

        if ($roleId === AuthenticatedActor::ANONYMOUS_ROLE_ID) {
            throw OperationSupport::validationError(
                '/role_id',
                sprintf(
                    'Role "%s" is reserved for unauthenticated anonymous visitors and cannot be assigned to user accounts.',
                    AuthenticatedActor::ANONYMOUS_ROLE_ID,
                ),
                'protected',
            );
        }

        $user = $this->users->findById($userId);
        if ($user === null) {
            throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $userId));
        }

        $role = $this->roles->findById($roleId);
        if ($role === null) {
            throw new ResourceNotFoundException(sprintf('Role "%s" was not found.', $roleId));
        }

        ActorAuthorizationResolver::assertActorCoversPermissions(
            actor: $context->actor,
            requestedPermissions: $role->permissions,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['user.admin'],
            discloseUncovered: false,
        );

        $beforeRoles = $user->roleIds;
        $alreadyAssigned = in_array($roleId, $beforeRoles, true);
        $afterRoles = $alreadyAssigned ? $beforeRoles : [...$beforeRoles, $roleId];
        sort($afterRoles);

        if (!$context->dryRun && !$alreadyAssigned) {
            $this->users->assignRole($userId, $roleId);
        }

        $beforeState = ['user_id' => $userId, 'role_ids' => $beforeRoles];
        $afterState = ['user_id' => $userId, 'role_ids' => $afterRoles];

        return new OperationResult(
            data: [
                'user_id' => $userId,
                'role_id' => $roleId,
                'role_ids' => $afterRoles,
                'assigned' => !$context->dryRun && !$alreadyAssigned,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => ['role_ids' => $beforeRoles],
                'after' => ['role_ids' => $afterRoles],
            ],
            target: 'user:' . $userId,
            beforeHash: OperationSupport::hashPayload($beforeState),
            afterHash: OperationSupport::hashPayload($afterState),
        );
    }
}
