<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Model\User;

interface UserRepositoryInterface
{
    public function findById(string $id): ?User;

    public function findByUsername(string $username): ?User;

    public function findByEmail(string $email): ?User;

    /**
     * @throws DuplicateUserException
     */
    public function save(User $user): void;

    /**
     * @return list<User>
     */
    public function list(int $limit = 50, int $offset = 0): array;

    public function assignRole(string $userId, string $roleId): void;

    public function revokeRole(string $userId, string $roleId): void;
}
