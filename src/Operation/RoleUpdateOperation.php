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
use PhrameCms\User\Model\Role;
use PhrameCms\User\Security\ActorAuthorizationResolver;

final readonly class RoleUpdateOperation implements OperationInterface
{
    public const string NAME = 'role.update';

    public function __construct(
        private RoleRepositoryInterface $roles,
        private UserRepositoryInterface $users,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Update an existing RBAC role label and/or permissions with lockout protection.',
            inputSchema: [
                'type' => 'object',
                'required' => ['role_id'],
                'properties' => [
                    'role_id' => OperationSupport::idSchema(),
                    'label' => OperationSupport::labelSchema(),
                    'permissions' => [
                        'type' => 'array',
                        'items' => ['type' => 'string', 'minLength' => 1],
                    ],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['role', 'updated'],
                'properties' => [
                    'role' => ['type' => 'object'],
                    'updated' => ['type' => 'boolean'],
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

        $hasLabel = array_key_exists('label', $input);
        $hasPermissions = array_key_exists('permissions', $input);

        if (!$hasLabel && !$hasPermissions) {
            throw OperationSupport::validationError(
                '/',
                'At least one of "label" or "permissions" must be provided.',
                'required',
            );
        }

        $label = null;
        if ($hasLabel) {
            $label = trim(OperationSupport::requireNonEmptyString($input, 'label'));
        }

        $permissions = null;
        if ($hasPermissions) {
            $permissions = OperationSupport::extractPermissionList($input, 'permissions', required: true);

            ActorAuthorizationResolver::assertActorCoversPermissions(
                actor: $context->actor,
                requestedPermissions: $permissions,
                roles: $this->roles,
                users: $this->users,
                operation: self::NAME,
                requiredPermissions: ['role.admin'],
            );
        }

        $role = $this->roles->findById($roleId);
        if ($role === null) {
            throw new ResourceNotFoundException(sprintf('Role "%s" was not found.', $roleId));
        }

        ActorAuthorizationResolver::assertActorDominatesRole(
            actor: $context->actor,
            targetRole: $role,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['role.admin'],
        );

        $newLabel = $label ?? $role->label;
        $newPermissions = $permissions ?? $role->permissions;

        if ($permissions !== null) {
            $protectedPermissions = [
                'role.admin' => 'role administration',
                'user.admin' => 'user administration',
                '*' => 'super-admin wildcard',
            ];

            foreach ($protectedPermissions as $protectedPermission => $description) {
                if (
                    OperationSupport::permissionsGrant($role->permissions, $protectedPermission)
                    && !OperationSupport::permissionsGrant($newPermissions, $protectedPermission)
                    && OperationSupport::wouldLockOutActiveRolePermission($this->roles, $this->users, $role->id, $protectedPermission)
                ) {
                    $message = $protectedPermission === '*'
                        ? sprintf(
                            'Cannot remove wildcard "*" access from role "%s" (%s) because it is the last active role granting %s access.',
                            $role->name,
                            $role->id,
                            $description,
                        )
                        : sprintf(
                            'Cannot remove wildcard or "%s" access from role "%s" (%s) because it is the last active role granting %s access.',
                            $protectedPermission,
                            $role->name,
                            $role->id,
                            $description,
                        );

                    throw new InvalidUserStateException($message);
                }
            }
        }

        $changed = $newLabel !== $role->label || $newPermissions !== $role->permissions;
        $updatedRole = $changed
            ? new Role(
                id: $role->id,
                name: $role->name,
                label: $newLabel,
                permissions: $newPermissions,
            )
            : $role;

        if (!$context->dryRun && $changed) {
            $this->roles->save($updatedRole);
        }

        $beforeArray = $role->toArray();
        $afterArray = $updatedRole->toArray();

        return new OperationResult(
            data: [
                'role' => $afterArray,
                'updated' => !$context->dryRun && $changed,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => $beforeArray,
                'after' => $afterArray,
            ],
            target: 'role:' . $role->id,
            beforeHash: OperationSupport::hashPayload($beforeArray),
            afterHash: OperationSupport::hashPayload($afterArray),
        );
    }
}
