<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Security\RbacPolicyEnforcer;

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
            $rawPermissions = $input['permissions'];
            if (!is_array($rawPermissions) || !array_is_list($rawPermissions)) {
                throw OperationSupport::validationError(
                    '/permissions',
                    'Field "permissions" must be a list of strings.',
                    'type',
                );
            }

            $validated = [];
            foreach ($rawPermissions as $index => $entry) {
                if (!is_string($entry) || trim($entry) === '') {
                    throw OperationSupport::validationError(
                        sprintf('/permissions/%d', $index),
                        'Entries in "permissions" must be non-empty strings.',
                        'minLength',
                    );
                }

                if (!RbacPolicyEnforcer::isValidPermission($entry)) {
                    throw OperationSupport::validationError(
                        sprintf('/permissions/%d', $index),
                        sprintf(
                            'Permission "%s" has invalid syntax. Use "*", "<prefix>.*", or dot-separated segments without whitespace.',
                            $entry,
                        ),
                        'format',
                    );
                }

                $validated[] = $entry;
            }

            $permissions = array_values(array_unique($validated));
        }

        $role = $this->roles->findById($roleId);
        if ($role === null) {
            throw new UserException(sprintf('Role "%s" was not found.', $roleId));
        }

        $newLabel = $label ?? $role->label;
        $newPermissions = $permissions ?? $role->permissions;

        if (
            $permissions !== null
            && OperationSupport::permissionsGrant($role->permissions, 'role.admin')
            && !OperationSupport::permissionsGrant($newPermissions, 'role.admin')
            && OperationSupport::wouldLockOutActiveRolePermission($this->roles, $this->users, $role->id, 'role.admin')
        ) {
            throw new UserException(sprintf(
                'Cannot remove wildcard or "role.admin" access from role "%s" (%s) because it is the last active role granting role administration access.',
                $role->name,
                $role->id,
            ));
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
