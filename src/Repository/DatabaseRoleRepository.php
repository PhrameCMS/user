<?php

declare(strict_types=1);

namespace PhrameCms\User\Repository;

use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Schema\UserSchemaInstaller;

final readonly class DatabaseRoleRepository implements RoleRepositoryInterface
{
    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    public function findById(string $id): ?Role
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ROLES)
            ->where('id', '=', $id)
            ->first();

        return $row === null ? null : $this->hydrateRole($row);
    }

    public function findByName(string $name): ?Role
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ROLES)
            ->where('name', '=', $name)
            ->first();

        return $row === null ? null : $this->hydrateRole($row);
    }

    /**
     * @throws ResourceConflictException|UserException
     */
    public function save(Role $role): void
    {
        $payload = [
            'name' => $role->name,
            'label' => $role->label,
            'permissions' => json_encode(array_values($role->permissions), JSON_THROW_ON_ERROR),
        ];

        $existing = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ROLES)
            ->select('id')
            ->where('id', '=', $role->id)
            ->first();

        try {
            if ($existing === null) {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_ROLES)
                    ->insert(['id' => $role->id, ...$payload]);
            } else {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_ROLES)
                    ->where('id', '=', $role->id)
                    ->update($payload);
            }
        } catch (UniqueConstraintViolationException $e) {
            throw new ResourceConflictException(
                sprintf('A role with name "%s" already exists.', $role->name),
                0,
                $e,
            );
        }
    }

    public function delete(string $id): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ROLES)
            ->where('id', '=', $id)
            ->delete();
    }

    public function countAssignedUsers(string $roleId): int
    {
        return $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->where('role_id', '=', $roleId)
            ->count();
    }

    /**
     * @return list<Role>
     * @throws UserException
     */
    public function list(int $limit = 50, int $offset = 0): array
    {
        if ($limit < 0 || $offset < 0) {
            throw new UserException('Limit and offset must be non-negative integers.');
        }

        if ($limit === 0) {
            return [];
        }

        $rows = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ROLES)
            ->orderBy('name', 'ASC')
            ->orderBy('id', 'ASC')
            ->limit($limit)
            ->offset($offset)
            ->get();

        $roles = [];
        foreach ($rows as $row) {
            $roles[] = $this->hydrateRole($row);
        }

        return $roles;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private function hydrateRole(array $row): Role
    {
        $rawPermissions = self::requireString($row, 'permissions');
        $decoded = json_decode($rawPermissions, true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($decoded)) {
            throw new UserException('Role permissions column must decode to a JSON array.');
        }

        $permissions = [];
        foreach ($decoded as $item) {
            if (!is_string($item)) {
                throw new UserException('Role permissions entries must be strings.');
            }

            $permissions[] = $item;
        }

        return new Role(
            id: self::requireString($row, 'id'),
            name: self::requireString($row, 'name'),
            label: self::requireString($row, 'label'),
            permissions: $permissions,
        );
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function requireString(array $row, string $column): string
    {
        $value = $row[$column] ?? null;

        if (!is_string($value)) {
            throw new UserException(sprintf(
                'Expected string column "%s", got "%s".',
                $column,
                get_debug_type($value),
            ));
        }

        return $value;
    }
}
