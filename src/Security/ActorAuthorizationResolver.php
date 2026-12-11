<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;

/**
 * Resolves an actor's effective role IDs and granted permissions using the canonical
 * authorization rules shared by {@see RbacPolicyEnforcer}, {@see \PhrameCms\User\Operation\AuthWhoamiOperation},
 * and privilege-boundary/attenuation checks.
 *
 * @internal
 */
final class ActorAuthorizationResolver
{
    /**
     * @param list<string> $requiredPermissions
     *
     * @return array{roles: list<string>, permissions: list<string>}
     *
     * @throws AuthorizationException
     */
    public static function resolve(
        ActorInterface $actor,
        RoleRepositoryInterface $roles,
        ?UserRepositoryInterface $users = null,
        string $operation = '',
        array $requiredPermissions = [],
    ): array {
        // AI Agent actors are strictly bound to explicit token scopes and never inherit human roles.
        // System actors likewise have no human roles and only report explicit scopes when resolved here.
        if ($actor->type() === ActorType::Agent || $actor->type() === ActorType::System) {
            return [
                'roles' => [],
                'permissions' => array_values(array_unique($actor->scopes())),
            ];
        }

        // Anonymous actors resolve permissions exclusively from role_anonymous
        // and must never query UserRepositoryInterface.
        if ($actor instanceof AuthenticatedActor && $actor->isAnonymous()) {
            $anonymousRole = $roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);

            if ($anonymousRole === null) {
                return [
                    'roles' => [],
                    'permissions' => [],
                ];
            }

            return [
                'roles' => [AuthenticatedActor::ANONYMOUS_ROLE_ID],
                'permissions' => array_values(array_unique($anonymousRole->permissions)),
            ];
        }

        $roleIds = $actor instanceof AuthenticatedActor ? $actor->roleIds() : [];

        if ($users !== null) {
            $user = $users->findById($actor->id());
            if ($user !== null) {
                if (!$user->active) {
                    throw AuthorizationException::denied(
                        actorId: $actor->id(),
                        operation: $operation,
                        requiredPermissions: $requiredPermissions,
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
            $role = $roles->findById($roleId);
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
            'permissions' => array_values(array_unique($granted)),
        ];
    }
}
