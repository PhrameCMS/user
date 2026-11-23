<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;

/**
 * Deny-by-default RBAC/scope policy enforcer implementing Core's PolicyEnforcerInterface.
 *
 * Authorization rules by actor type:
 * - {@see ActorType::System}: Permitted ONLY when `$context[self::INTERNAL_SYSTEM_CONTEXT_KEY] === true`.
 * - {@see ActorType::Agent}: Strictly bound to the actor's explicit `scopes()` allowlist;
 *   NEVER inherits human role permissions even when `onBehalfOf()` or `roleIds()` is populated.
 * - {@see ActorType::Human}: Resolves permissions from assigned `Role` entities plus any explicit `scopes()`.
 */
final readonly class RbacPolicyEnforcer implements PolicyEnforcerInterface
{
    public const string INTERNAL_SYSTEM_CONTEXT_KEY = 'internal_system';

    public function __construct(
        private RoleRepositoryInterface $roles,
        private ?UserRepositoryInterface $users = null,
    ) {}

    /**
     * @param list<string> $requiredPermissions
     * @param array<string, mixed> $context
     *
     * @throws AuthorizationException
     */
    public function assertAllowed(
        ActorInterface $actor,
        string $operation,
        array $requiredPermissions,
        array $context = [],
    ): void {
        if ($actor->type() === ActorType::System) {
            if (($context[self::INTERNAL_SYSTEM_CONTEXT_KEY] ?? null) === true) {
                return;
            }

            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: 'System actors are only allowed in explicitly internal system contexts.',
            );
        }

        $grantedPermissions = $this->resolveGrantedPermissions($actor, $operation, $requiredPermissions);

        if ($requiredPermissions === []) {
            return;
        }

        $missingPermissions = [];
        foreach ($requiredPermissions as $required) {
            if (!$this->isPermissionGranted($grantedPermissions, $required)) {
                $missingPermissions[] = $required;
            }
        }

        if ($missingPermissions !== []) {
            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: sprintf('Missing required permissions: %s.', implode(', ', $missingPermissions)),
            );
        }
    }

    /**
     * Checks whether a granted permission pattern satisfies a concrete required permission.
     *
     * Supported wildcards:
     * - `*` (super-admin wildcard, matches any valid permission)
     * - `<prefix>.*` (segment suffix wildcard respecting dot boundaries, e.g. `entity.content.*`
     *   matches `entity.content.read` and `entity.content.article.delete`, but NOT `entity.content_type.read`)
     *
     * Partial segment wildcards such as `entity.content.art*` or middle wildcards such as `entity.*.read`
     * are rejected and never match.
     */
    public static function matchesPermission(string $granted, string $required): bool
    {
        if (!self::isValidPermissionSegments($required)) {
            return false;
        }

        if ($granted === '*') {
            return true;
        }

        if (str_ends_with($granted, '.*')) {
            $prefix = substr($granted, 0, -2);
            if (!self::isValidPermissionSegments($prefix)) {
                return false;
            }

            return str_starts_with($required, $prefix . '.');
        }

        if (!self::isValidPermissionSegments($granted)) {
            return false;
        }

        return $granted === $required;
    }

    /**
     * @param list<string> $requiredPermissions
     * @return list<string>
     * @throws AuthorizationException
     */
    private function resolveGrantedPermissions(
        ActorInterface $actor,
        string $operation,
        array $requiredPermissions,
    ): array {
        // AI Agent actors are strictly bound to explicit token scopes and never inherit human roles.
        if ($actor->type() === ActorType::Agent) {
            return $actor->scopes();
        }

        $roleIds = $actor instanceof AuthenticatedActor ? $actor->roleIds() : [];

        if ($this->users !== null) {
            $user = $this->users->findById($actor->id());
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

        $granted = [];
        foreach (array_values(array_unique($roleIds)) as $roleId) {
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

        return $granted;
    }

    /**
     * @param list<string> $grantedPermissions
     */
    private function isPermissionGranted(array $grantedPermissions, string $required): bool
    {
        foreach ($grantedPermissions as $granted) {
            if (self::matchesPermission($granted, $required)) {
                return true;
            }
        }

        return false;
    }

    private static function isValidPermissionSegments(string $permission): bool
    {
        if ($permission === '' || str_contains($permission, '*')) {
            return false;
        }

        foreach (explode('.', $permission) as $segment) {
            if ($segment === '' || preg_match('/\s/', $segment) === 1) {
                return false;
            }
        }

        return true;
    }
}
