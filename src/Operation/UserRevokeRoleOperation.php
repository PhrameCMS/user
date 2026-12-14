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
use PhrameCms\User\Exception\ResourceNotFoundException;

final readonly class UserRevokeRoleOperation implements OperationInterface
{
    public const string NAME = 'user.revoke_role';

    public function __construct(
        private UserRepositoryInterface $users,
        private RoleRepositoryInterface $roles,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Revoke an assigned RBAC role from an existing user with last-admin lockout protection.',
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
                'required' => ['user_id', 'role_id', 'role_ids', 'revoked'],
                'properties' => [
                    'user_id' => ['type' => 'string'],
                    'role_id' => ['type' => 'string'],
                    'role_ids' => ['type' => 'array'],
                    'revoked' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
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

        $user = $this->users->findById($userId);
        if ($user === null) {
            throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $userId));
        }

        if ($this->roles->findById($roleId) === null) {
            throw new ResourceNotFoundException(sprintf('Role "%s" was not found.', $roleId));
        }

        $beforeRoles = $user->roleIds;
        $wasAssigned = in_array($roleId, $beforeRoles, true);
        $afterRoles = array_values(array_filter(
            $beforeRoles,
            static fn(string $assignedRoleId): bool => $assignedRoleId !== $roleId,
        ));
        sort($afterRoles);

        if ($wasAssigned && $user->active) {
            $adminRoleIds = OperationSupport::collectPrivilegedRoleIds($this->roles, 'user.admin');
            $hadAdminRole = OperationSupport::hasAnyRoleId($beforeRoles, $adminRoleIds);
            $retainsAdminRole = OperationSupport::hasAnyRoleId($afterRoles, $adminRoleIds);

            if (
                $hadAdminRole
                && !$retainsAdminRole
                && !OperationSupport::hasAnotherActiveUserWithAnyRole($this->users, $adminRoleIds, $user->id)
            ) {
                throw new InvalidUserStateException('Cannot revoke the last admin role from the last active admin user.');
            }
        }

        if (!$context->dryRun && $wasAssigned) {
            $this->users->revokeRole($userId, $roleId);
        }

        $beforeState = ['user_id' => $userId, 'role_ids' => $beforeRoles];
        $afterState = ['user_id' => $userId, 'role_ids' => $afterRoles];

        return new OperationResult(
            data: [
                'user_id' => $userId,
                'role_id' => $roleId,
                'role_ids' => $afterRoles,
                'revoked' => !$context->dryRun && $wasAssigned,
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
