<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;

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

    /**
     * Resolves all deduplicated permissions granted by a user's assigned roles,
     * independent of the user's active flag (used for target privilege-dominance checks).
     *
     * @return list<string>
     */
    public static function resolveUserRolePermissions(User $user, RoleRepositoryInterface $roles): array
    {
        $permissions = [];
        foreach (array_values(array_unique($user->roleIds)) as $roleId) {
            $role = $roles->findById($roleId);
            if ($role === null) {
                continue;
            }

            foreach ($role->permissions as $permission) {
                $permissions[] = $permission;
            }
        }

        return array_values(array_unique($permissions));
    }

    /**
     * Checks whether a single granted permission pattern covers (dominates) a target permission pattern.
     */
    public static function permissionCovers(string $granted, string $target): bool
    {
        if (!RbacPolicyEnforcer::isValidPermission($granted)) {
            return false;
        }

        if ($granted === '*') {
            return true;
        }

        if ($target === '*') {
            return false;
        }

        if (str_ends_with($target, '.*')) {
            if (!RbacPolicyEnforcer::isValidPermission($target) || !str_ends_with($granted, '.*')) {
                return false;
            }

            $grantedPrefix = substr($granted, 0, -2);
            $targetPrefix = substr($target, 0, -2);

            return $grantedPrefix === $targetPrefix
                || str_starts_with($targetPrefix, $grantedPrefix . '.');
        }

        return RbacPolicyEnforcer::matchesPermission($granted, $target);
    }

    /**
     * Checks whether a set of granted permissions covers every permission in `$targetPermissions`.
     *
     * @param list<string> $grantedPermissions
     * @param list<string> $targetPermissions
     */
    public static function permissionsCover(array $grantedPermissions, array $targetPermissions): bool
    {
        return self::uncoveredPermissions($grantedPermissions, $targetPermissions) === [];
    }

    /**
     * Returns the deduplicated subset of `$targetPermissions` not covered by `$grantedPermissions`.
     *
     * @param list<string> $grantedPermissions
     * @param list<string> $targetPermissions
     *
     * @return list<string>
     */
    public static function uncoveredPermissions(array $grantedPermissions, array $targetPermissions): array
    {
        $uncovered = [];

        foreach (array_values(array_unique($targetPermissions)) as $target) {
            $covered = false;
            foreach ($grantedPermissions as $granted) {
                if (self::permissionCovers($granted, $target)) {
                    $covered = true;
                    break;
                }
            }

            if (!$covered) {
                $uncovered[] = $target;
            }
        }

        return $uncovered;
    }

    /**
     * Asserts that `$actor`'s effective permissions dominate all permissions held by `$targetUser`.
     * Trusted `ActorType::System` actors bypass this check (gated at {@see RbacPolicyEnforcer}).
     *
     * @param list<string> $requiredPermissions
     *
     * @throws AuthorizationException
     */
    public static function assertActorDominatesUser(
        ActorInterface $actor,
        User $targetUser,
        RoleRepositoryInterface $roles,
        UserRepositoryInterface $users,
        string $operation,
        array $requiredPermissions = [],
    ): void {
        if ($actor->type() === ActorType::System) {
            return;
        }

        $callerPermissions = self::resolve(
            actor: $actor,
            roles: $roles,
            users: $users,
            operation: $operation,
            requiredPermissions: $requiredPermissions,
        )['permissions'];
        $targetPermissions = self::resolveUserRolePermissions($targetUser, $roles);

        if (!self::permissionsCover($callerPermissions, $targetPermissions)) {
            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: 'Actor permissions do not cover target user effective permissions.',
            );
        }
    }

    /**
     * Asserts that `$actor`'s effective permissions dominate all existing permissions held by `$targetRole`.
     * Trusted `ActorType::System` actors bypass this check (gated at {@see RbacPolicyEnforcer}).
     *
     * @param list<string> $requiredPermissions
     *
     * @throws AuthorizationException
     */
    public static function assertActorDominatesRole(
        ActorInterface $actor,
        Role $targetRole,
        RoleRepositoryInterface $roles,
        UserRepositoryInterface $users,
        string $operation,
        array $requiredPermissions = [],
    ): void {
        if ($actor->type() === ActorType::System) {
            return;
        }

        $callerPermissions = self::resolve(
            actor: $actor,
            roles: $roles,
            users: $users,
            operation: $operation,
            requiredPermissions: $requiredPermissions,
        )['permissions'];

        if (!self::permissionsCover($callerPermissions, $targetRole->permissions)) {
            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: 'Actor permissions do not cover target role effective permissions.',
            );
        }
    }

    /**
     * Asserts that `$actor`'s effective permissions cover every permission in `$requestedPermissions`.
     * Trusted `ActorType::System` actors bypass this check (gated at {@see RbacPolicyEnforcer}).
     *
     * @param list<string> $requestedPermissions
     * @param list<string> $requiredPermissions
     *
     * @throws AuthorizationException
     */
    public static function assertActorCoversPermissions(
        ActorInterface $actor,
        array $requestedPermissions,
        RoleRepositoryInterface $roles,
        ?UserRepositoryInterface $users,
        string $operation,
        array $requiredPermissions = [],
        bool $discloseUncovered = true,
    ): void {
        if ($actor->type() === ActorType::System) {
            return;
        }

        $callerPermissions = self::resolve(
            actor: $actor,
            roles: $roles,
            users: $users,
            operation: $operation,
            requiredPermissions: $requiredPermissions,
        )['permissions'];

        $uncovered = self::uncoveredPermissions($callerPermissions, $requestedPermissions);
        if ($uncovered !== []) {
            $reason = $discloseUncovered
                ? sprintf(
                    'Actor cannot grant permissions outside their own effective permissions: %s.',
                    implode(', ', $uncovered),
                )
                : 'Actor cannot assign roles granting permissions outside their own effective permissions.';

            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: $reason,
            );
        }
    }
}
