<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Security\ActorAuthorizationResolver;

final readonly class RoleCreateOperation implements OperationInterface
{
    public const string NAME = 'role.create';

    public function __construct(
        private RoleRepositoryInterface $roles,
        private UserRepositoryInterface $users,
    ) {}

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Create a new RBAC role.',
            inputSchema: [
                'type' => 'object',
                'required' => ['name', 'label'],
                'properties' => [
                    'id' => OperationSupport::idSchema(),
                    'name' => OperationSupport::labelSchema(),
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
                'required' => ['role', 'created'],
                'properties' => [
                    'role' => ['type' => 'object'],
                    'created' => ['type' => 'boolean'],
                ],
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
        $name = trim(OperationSupport::requireNonEmptyString($input, 'name'));
        $label = trim(OperationSupport::requireNonEmptyString($input, 'label'));
        $permissions = OperationSupport::extractPermissionList($input, 'permissions');
        $explicitId = OperationSupport::optionalNonEmptyString($input, 'id');

        ActorAuthorizationResolver::assertActorCoversPermissions(
            actor: $context->actor,
            requestedPermissions: $permissions,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['role.admin'],
        );

        if ($explicitId !== null && $this->roles->findById($explicitId) !== null) {
            throw new ResourceConflictException(sprintf('A role with id "%s" already exists.', $explicitId));
        }

        if ($this->roles->findByName($name) !== null) {
            throw new ResourceConflictException(sprintf('A role with name "%s" already exists.', $name));
        }

        $roleId = $explicitId ?? ($context->dryRun ? 'role_preview' : 'role_' . bin2hex(random_bytes(16)));
        $role = new Role(
            id: $roleId,
            name: $name,
            label: $label,
            permissions: $permissions,
        );

        if (!$context->dryRun) {
            $this->roles->save($role);
        }

        $roleArray = $role->toArray();

        return new OperationResult(
            data: [
                'role' => $roleArray,
                'created' => !$context->dryRun,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => null,
                'after' => $roleArray,
            ],
            target: 'role:' . $role->id,
            beforeHash: null,
            afterHash: OperationSupport::hashPayload($roleArray),
        );
    }
}
