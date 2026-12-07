<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\User\Model\Role;

interface RoleRepositoryInterface
{
    public function findById(string $id): ?Role;

    public function findByName(string $name): ?Role;

    public function save(Role $role): void;

    public function delete(string $id): void;

    public function countAssignedUsers(string $roleId): int;

    /**
     * @return list<Role>
     */
    public function list(int $limit = 50, int $offset = 0): array;
}
