<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Schema\ValidationError;
use PhrameCms\Core\Schema\ValidationResult;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\RbacPolicyEnforcer;

/**
 * @internal
 */
final class OperationSupport
{
    public const int DEFAULT_LIMIT = 50;
    public const int MAX_LIMIT = 200;

    /**
     * @return array<string, mixed>
     */
    public static function idSchema(): array
    {
        return ['type' => 'string', 'minLength' => 1, 'maxLength' => 64];
    }

    /**
     * @return array<string, mixed>
     */
    public static function labelSchema(): array
    {
        return ['type' => 'string', 'minLength' => 1, 'maxLength' => 191];
    }

    /**
     * @return array<string, mixed>
     */
    public static function paginationInputSchema(): array
    {
        return [
            'type' => 'object',
            'properties' => [
                'limit' => ['type' => 'integer', 'minimum' => 0, 'maximum' => self::MAX_LIMIT],
                'offset' => ['type' => 'integer', 'minimum' => 0],
            ],
            'additionalProperties' => false,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function listOutputSchema(string $itemsKey): array
    {
        return [
            'type' => 'object',
            'required' => [$itemsKey, 'count', 'limit', 'offset'],
            'properties' => [
                $itemsKey => ['type' => 'array'],
                'count' => ['type' => 'integer'],
                'limit' => ['type' => 'integer'],
                'offset' => ['type' => 'integer'],
            ],
        ];
    }

    /**
     * @param array<string, mixed> $input
     *
     * @return array{limit: int, offset: int}
     *
     * @throws ValidationException
     */
    public static function extractPagination(array $input): array
    {
        $limit = self::DEFAULT_LIMIT;
        if (array_key_exists('limit', $input)) {
            if (!is_int($input['limit']) || $input['limit'] < 0 || $input['limit'] > self::MAX_LIMIT) {
                throw self::validationError(
                    '/limit',
                    sprintf('Limit must be an integer between 0 and %d.', self::MAX_LIMIT),
                    'range',
                );
            }
            $limit = $input['limit'];
        }

        $offset = 0;
        if (array_key_exists('offset', $input)) {
            if (!is_int($input['offset']) || $input['offset'] < 0) {
                throw self::validationError('/offset', 'Offset must be a non-negative integer.', 'minimum');
            }
            $offset = $input['offset'];
        }

        return ['limit' => $limit, 'offset' => $offset];
    }

    /**
     * @param array<string, mixed> $input
     *
     * @throws ValidationException
     */
    public static function requireNonEmptyString(array $input, string $key): string
    {
        $value = $input[$key] ?? null;

        if (!is_string($value) || trim($value) === '') {
            throw self::validationError('/' . $key, sprintf('Field "%s" must be a non-empty string.', $key), 'minLength');
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $input
     *
     * @throws ValidationException
     */
    public static function optionalNonEmptyString(array $input, string $key): ?string
    {
        if (!array_key_exists($key, $input) || $input[$key] === null) {
            return null;
        }

        $value = $input[$key];
        if (!is_string($value) || trim($value) === '') {
            throw self::validationError('/' . $key, sprintf('Field "%s" must be a non-empty string or null.', $key), 'minLength');
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $input
     *
     * @return list<string>
     *
     * @throws ValidationException
     */
    public static function extractStringList(array $input, string $key, bool $required = false): array
    {
        if (!array_key_exists($key, $input)) {
            if ($required) {
                throw self::validationError('/' . $key, sprintf('Required field "%s" is missing.', $key), 'required');
            }

            return [];
        }

        $raw = $input[$key];
        if (!is_array($raw) || !array_is_list($raw)) {
            throw self::validationError('/' . $key, sprintf('Field "%s" must be a list of strings.', $key), 'type');
        }

        $values = [];
        foreach ($raw as $index => $item) {
            if (!is_string($item) || trim($item) === '') {
                throw self::validationError(
                    sprintf('/%s/%d', $key, $index),
                    sprintf('Entries in "%s" must be non-empty strings.', $key),
                    'minLength',
                );
            }
            $values[] = $item;
        }

        return array_values(array_unique($values));
    }

    /**
     * Extracts a deduplicated list of syntactically valid permission patterns.
     *
     * @param array<string, mixed> $input
     *
     * @return list<string>
     *
     * @throws ValidationException
     */
    public static function extractPermissionList(array $input, string $key, bool $required = false): array
    {
        if (!array_key_exists($key, $input)) {
            if ($required) {
                throw self::validationError('/' . $key, sprintf('Required field "%s" is missing.', $key), 'required');
            }

            return [];
        }

        $raw = $input[$key];
        if (!is_array($raw) || !array_is_list($raw)) {
            throw self::validationError('/' . $key, sprintf('Field "%s" must be a list of strings.', $key), 'type');
        }

        $values = [];
        foreach ($raw as $index => $item) {
            if (!is_string($item) || trim($item) === '') {
                throw self::validationError(
                    sprintf('/%s/%d', $key, $index),
                    sprintf('Entries in "%s" must be non-empty strings.', $key),
                    'minLength',
                );
            }

            if (!RbacPolicyEnforcer::isValidPermission($item)) {
                throw self::validationError(
                    sprintf('/%s/%d', $key, $index),
                    sprintf(
                        'Permission "%s" has invalid syntax. Use "*", "<prefix>.*", or dot-separated segments without whitespace.',
                        $item,
                    ),
                    'format',
                );
            }

            $values[] = $item;
        }

        return array_values(array_unique($values));
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function hashPayload(array $payload): string
    {
        return 'sha256:' . hash('sha256', json_encode($payload, JSON_THROW_ON_ERROR));
    }

    public static function validationError(string $path, string $message, string $keyword = 'validation'): ValidationException
    {
        return ValidationException::fromResult(
            ValidationResult::invalid([
                new ValidationError(
                    path: $path,
                    message: $message,
                    keyword: $keyword,
                ),
            ]),
            $message,
        );
    }

    /**
     * @param list<string> $permissions
     */
    public static function permissionsGrant(array $permissions, string $requiredPermission): bool
    {
        foreach ($permissions as $granted) {
            if (ActorAuthorizationResolver::permissionCovers($granted, $requiredPermission)) {
                return true;
            }
        }

        return false;
    }

    public static function roleGrantsPermission(Role $role, string $permission): bool
    {
        return self::permissionsGrant($role->permissions, $permission);
    }

    /**
     * Collects all role IDs whose permissions satisfy the given required permission.
     *
     * @return array<string, true>
     */
    public static function collectPrivilegedRoleIds(RoleRepositoryInterface $roles, string $permission): array
    {
        /** @var array<string, true> $privileged */
        $privileged = [];
        $offset = 0;

        while (true) {
            $batch = $roles->list(self::MAX_LIMIT, $offset);
            foreach ($batch as $role) {
                if (self::roleGrantsPermission($role, $permission)) {
                    $privileged[$role->id] = true;
                }
            }

            if (count($batch) < self::MAX_LIMIT) {
                break;
            }

            $offset += self::MAX_LIMIT;
        }

        return $privileged;
    }

    /**
     * Checks whether any list of role IDs contains at least one role ID in the privileged set.
     *
     * @param list<string> $roleIds
     * @param array<string, true> $privilegedRoleIds
     */
    public static function hasAnyRoleId(array $roleIds, array $privilegedRoleIds): bool
    {
        foreach ($roleIds as $roleId) {
            if (isset($privilegedRoleIds[$roleId])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Checks whether at least one active user other than `$excludeUserId` holds any role in `$privilegedRoleIds`.
     *
     * @param array<string, true> $privilegedRoleIds
     */
    public static function hasAnotherActiveUserWithAnyRole(
        UserRepositoryInterface $users,
        array $privilegedRoleIds,
        string $excludeUserId,
    ): bool {
        if ($privilegedRoleIds === []) {
            return false;
        }

        $offset = 0;

        while (true) {
            $batch = $users->list(self::MAX_LIMIT, $offset);
            foreach ($batch as $candidate) {
                if (!$candidate->active || $candidate->id === $excludeUserId) {
                    continue;
                }

                if (self::hasAnyRoleId($candidate->roleIds, $privilegedRoleIds)) {
                    return true;
                }
            }

            if (count($batch) < self::MAX_LIMIT) {
                break;
            }

            $offset += self::MAX_LIMIT;
        }

        return false;
    }

    /**
     * Returns true when removing `$requiredPermission` from `$targetRoleId` would leave
     * zero active users with any role granting `$requiredPermission`, while at least one
     * active user currently relies on `$targetRoleId` for it.
     */
    public static function wouldLockOutActiveRolePermission(
        RoleRepositoryInterface $roles,
        UserRepositoryInterface $users,
        string $targetRoleId,
        string $requiredPermission,
    ): bool {
        $otherPrivilegedRoleIds = self::collectPrivilegedRoleIds($roles, $requiredPermission);
        unset($otherPrivilegedRoleIds[$targetRoleId]);

        $targetUsedByActiveUser = false;
        $offset = 0;

        while (true) {
            $batch = $users->list(self::MAX_LIMIT, $offset);
            foreach ($batch as $user) {
                if (!$user->active) {
                    continue;
                }

                if (in_array($targetRoleId, $user->roleIds, true)) {
                    $targetUsedByActiveUser = true;
                }

                if (self::hasAnyRoleId($user->roleIds, $otherPrivilegedRoleIds)) {
                    return false;
                }
            }

            if (count($batch) < self::MAX_LIMIT) {
                break;
            }

            $offset += self::MAX_LIMIT;
        }

        return $targetUsedByActiveUser;
    }
}
