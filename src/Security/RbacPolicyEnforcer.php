<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;

/**
 * Deny-by-default RBAC/scope policy enforcer implementing Core's OperationVisibilityEnforcerInterface.
 *
 * Authorization rules by actor type:
 * - {@see ActorType::System}: Permitted ONLY when `$context[self::INTERNAL_SYSTEM_CONTEXT_KEY] === true`.
 * - {@see ActorType::Agent}: Strictly bound to the actor's explicit `scopes()` allowlist;
 *   NEVER inherits human role permissions even when `onBehalfOf()` or `roleIds()` is populated.
 * - Anonymous actor ({@see AuthenticatedActor::isAnonymous()}): Resolves permissions exclusively
 *   from `role_anonymous` and NEVER queries {@see UserRepositoryInterface}.
 * - {@see ActorType::Human}: Resolves permissions from assigned `Role` entities plus any explicit `scopes()`.
 */
final readonly class RbacPolicyEnforcer implements OperationVisibilityEnforcerInterface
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
        $this->assertAllowedWithResolvedPermissions($actor, $operation, $requiredPermissions, $context);
    }

    public static function isValidPermission(string $permission): bool
    {
        if ($permission === '*') {
            return true;
        }

        if (str_ends_with($permission, '.*')) {
            return self::isValidPermissionSegments(substr($permission, 0, -2));
        }

        return self::isValidPermissionSegments($permission);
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

    public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
    {
        try {
            $grantedPermissions = $this->assertAllowedWithResolvedPermissions(
                $actor,
                $metadata->name,
                $metadata->requiredPermissions,
                [],
            );
        } catch (AuthorizationException) {
            return false;
        }

        if ($metadata->discoveryPermissionPatterns === []) {
            return true;
        }

        foreach ($metadata->discoveryPermissionPatterns as $pattern) {
            foreach ($grantedPermissions as $granted) {
                if (self::matchesDiscoveryPattern($granted, $pattern)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Checks whether a granted permission satisfies a discovery permission pattern.
     *
     * Returns `true` iff there exists at least one valid concrete dot-separated permission `C`
     * such that {@see self::matchesPermission()} returns `true` for `($granted, C)` AND `C`
     * matches `$pattern` where each `*` segment in `$pattern` consumes one or more valid segments.
     */
    public static function matchesDiscoveryPattern(string $granted, string $pattern): bool
    {
        $patternSegments = self::parseDiscoveryPattern($pattern);
        if ($patternSegments === null) {
            return false;
        }

        if ($granted === '*') {
            return true;
        }

        $isPrefixWildcard = str_ends_with($granted, '.*');
        $literalGranted = $isPrefixWildcard ? substr($granted, 0, -2) : $granted;

        if (!self::isValidPermissionSegments($literalGranted)) {
            return false;
        }

        $grantedSegments = explode('.', $literalGranted);
        $patternCount = count($patternSegments);

        /** @var array<int, bool> $dp */
        $dp = array_fill(0, $patternCount + 1, false);
        $dp[0] = true;

        foreach ($grantedSegments as $segment) {
            /** @var array<int, bool> $next */
            $next = array_fill(0, $patternCount + 1, false);

            for ($j = 0; $j < $patternCount; $j++) {
                if (!$dp[$j]) {
                    continue;
                }

                if ($patternSegments[$j] === '*') {
                    $next[$j] = true;
                    $next[$j + 1] = true;
                } elseif ($patternSegments[$j] === $segment) {
                    $next[$j + 1] = true;
                }
            }

            $dp = $next;
        }

        if ($isPrefixWildcard) {
            for ($j = 0; $j < $patternCount; $j++) {
                if ($dp[$j]) {
                    return true;
                }
            }

            return false;
        }

        return $dp[$patternCount];
    }

    /**
     * @param list<string> $requiredPermissions
     * @param array<string, mixed> $context
     *
     * @return list<string>
     *
     * @throws AuthorizationException
     */
    private function assertAllowedWithResolvedPermissions(
        ActorInterface $actor,
        string $operation,
        array $requiredPermissions,
        array $context,
    ): array {
        if ($actor->type() === ActorType::System) {
            if (($context[self::INTERNAL_SYSTEM_CONTEXT_KEY] ?? null) === true) {
                return [];
            }

            throw AuthorizationException::denied(
                actorId: $actor->id(),
                operation: $operation,
                requiredPermissions: $requiredPermissions,
                reason: 'System actors are only allowed in explicitly internal system contexts.',
            );
        }

        $grantedPermissions = $this->resolveGrantedPermissions($actor, $operation, $requiredPermissions);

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

        return $grantedPermissions;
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

        // Anonymous actors resolve permissions exclusively from role_anonymous
        // and must never query UserRepositoryInterface.
        if ($actor instanceof AuthenticatedActor && $actor->isAnonymous()) {
            $anonymousRole = $this->roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);

            return $anonymousRole !== null ? $anonymousRole->permissions : [];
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

    /**
     * @return non-empty-list<string>|null
     */
    private static function parseDiscoveryPattern(string $pattern): ?array
    {
        $segments = explode('.', $pattern);

        foreach ($segments as $segment) {
            if ($segment === '*') {
                continue;
            }

            if ($segment === '' || str_contains($segment, '*') || preg_match('/\s/', $segment) === 1) {
                return null;
            }
        }

        return $segments;
    }
}
