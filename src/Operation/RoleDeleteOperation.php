<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\InvalidUserStateException;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Security\AuthenticatedActor;

final readonly class RoleDeleteOperation implements OperationInterface
{
    public const string NAME = 'role.delete';

    public function __construct(
        private RoleRepositoryInterface $roles,
        private UserRepositoryInterface $users,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Delete an unassigned RBAC role with assignment and admin lockout safety checks.',
            inputSchema: [
                'type' => 'object',
                'required' => ['role_id'],
                'properties' => [
                    'role_id' => OperationSupport::idSchema(),
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['role', 'deleted'],
                'properties' => [
                    'role' => ['type' => 'object'],
                    'deleted' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
            requiredPermissions: ['role.admin'],
            mutatesState: true,
            supportsDryRun: true,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $roleId = OperationSupport::requireNonEmptyString($input, 'role_id');

        if ($roleId === AuthenticatedActor::ANONYMOUS_ROLE_ID) {
            throw OperationSupport::validationError(
                '/role_id',
                sprintf(
                    'Role "%s" is a protected system role and cannot be deleted. Clear its permissions to [] to disable anonymous access.',
                    AuthenticatedActor::ANONYMOUS_ROLE_ID,
                ),
                'protected',
            );
        }

        $role = $this->roles->findById($roleId);
        if ($role === null) {
            throw new ResourceNotFoundException(sprintf('Role "%s" was not found.', $roleId));
        }

        $assignedUsers = $this->roles->countAssignedUsers($role->id);
        $wouldLockOut = OperationSupport::permissionsGrant($role->permissions, 'role.admin')
            && OperationSupport::wouldLockOutActiveRolePermission($this->roles, $this->users, $role->id, 'role.admin');

        if ($wouldLockOut) {
            throw new InvalidUserStateException(sprintf(
                'Cannot delete role "%s" (%s): it is currently assigned to %d user(s) and is the last active role granting wildcard or "role.admin" access.',
                $role->name,
                $role->id,
                $assignedUsers,
            ));
        }

        if ($assignedUsers > 0) {
            throw new ResourceConflictException(sprintf(
                'Cannot delete role "%s" (%s) because it is currently assigned to %d user(s).',
                $role->name,
                $role->id,
                $assignedUsers,
            ));
        }

        if (!$context->dryRun) {
            $this->roles->delete($role->id);
        }

        $beforeArray = $role->toArray();

        return new OperationResult(
            data: [
                'role' => $beforeArray,
                'deleted' => !$context->dryRun,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => $beforeArray,
                'after' => null,
            ],
            target: 'role:' . $role->id,
            beforeHash: OperationSupport::hashPayload($beforeArray),
            afterHash: null,
        );
    }
}
