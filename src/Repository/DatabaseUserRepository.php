<?php

declare(strict_types=1);

namespace PhrameCms\User\Repository;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\User;
use PhrameCms\User\Schema\UserSchemaInstaller;
use SensitiveParameter;

final readonly class DatabaseUserRepository implements UserRepositoryInterface
{
    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    /**
     * @throws UserException
     */
    public function hashPassword(#[SensitiveParameter] string $plaintextPassword): string
    {
        if ($plaintextPassword === '') {
            throw new UserException('Password cannot be empty.');
        }

        return password_hash($plaintextPassword, PASSWORD_ARGON2ID);
    }

    public function verifyPassword(User $user, #[SensitiveParameter] string $plaintextPassword): bool
    {
        $passwordHash = $user->passwordHash();

        if ($passwordHash === null || $passwordHash === '' || $plaintextPassword === '') {
            return false;
        }

        return password_verify($plaintextPassword, $passwordHash);
    }

    public function findById(string $id): ?User
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->where('id', '=', $id)
            ->first();

        if ($row === null) {
            return null;
        }

        return $this->hydrateUser($row, $this->fetchRoleIds($id));
    }

    public function findByUsername(string $username): ?User
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->where('username', '=', $username)
            ->first();

        if ($row === null) {
            return null;
        }

        $userId = self::requireString($row, 'id');

        return $this->hydrateUser($row, $this->fetchRoleIds($userId));
    }

    public function findByEmail(string $email): ?User
    {
        $normalizedEmail = User::normalizeEmail($email);

        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->where('email', '=', $normalizedEmail)
            ->first();

        if ($row === null) {
            return null;
        }

        $userId = self::requireString($row, 'id');

        return $this->hydrateUser($row, $this->fetchRoleIds($userId));
    }

    /**
     * @throws DuplicateUserException
     */
    public function save(User $user): void
    {
        $normalizedEmail = User::normalizeEmail($user->email);

        $existingByUsername = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->select('id')
            ->where('username', '=', $user->username)
            ->first();

        if ($existingByUsername !== null && self::requireString($existingByUsername, 'id') !== $user->id) {
            throw new DuplicateUserException(sprintf(
                'A user with username "%s" already exists.',
                $user->username,
            ));
        }

        $existingByEmail = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->select('id')
            ->where('email', '=', $normalizedEmail)
            ->first();

        if ($existingByEmail !== null && self::requireString($existingByEmail, 'id') !== $user->id) {
            throw new DuplicateUserException(sprintf(
                'A user with email "%s" already exists.',
                $normalizedEmail,
            ));
        }

        $payload = [
            'username' => $user->username,
            'email' => $normalizedEmail,
            'password_hash' => $user->passwordHash(),
            'active' => $user->active,
            'created_at' => self::formatDateTime($user->createdAt),
            'updated_at' => self::formatDateTime($user->updatedAt),
        ];

        $this->connection->transactional(function (ConnectionInterface $conn) use ($user, $payload, $normalizedEmail): void {
            $existing = $conn->query()
                ->table(UserSchemaInstaller::TABLE_USERS)
                ->select('id')
                ->where('id', '=', $user->id)
                ->first();

            try {
                if ($existing === null) {
                    $conn->query()
                        ->table(UserSchemaInstaller::TABLE_USERS)
                        ->insert(['id' => $user->id, ...$payload]);
                } else {
                    $conn->query()
                        ->table(UserSchemaInstaller::TABLE_USERS)
                        ->where('id', '=', $user->id)
                        ->update($payload);
                }
            } catch (UniqueConstraintViolationException $e) {
                throw new DuplicateUserException(
                    sprintf('A user with username "%s" or email "%s" already exists.', $user->username, $normalizedEmail),
                    0,
                    $e,
                );
            }

            $conn->query()
                ->table(UserSchemaInstaller::TABLE_USER_ROLES)
                ->where('user_id', '=', $user->id)
                ->delete();

            foreach (array_values(array_unique($user->roleIds)) as $roleId) {
                $conn->query()
                    ->table(UserSchemaInstaller::TABLE_USER_ROLES)
                    ->insert([
                        'user_id' => $user->id,
                        'role_id' => $roleId,
                    ]);
            }
        });
    }

    /**
     * @return list<User>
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
            ->table(UserSchemaInstaller::TABLE_USERS)
            ->orderBy('created_at', 'ASC')
            ->orderBy('id', 'ASC')
            ->limit($limit)
            ->offset($offset)
            ->get();

        if ($rows === []) {
            return [];
        }

        $userIds = [];
        foreach ($rows as $row) {
            $userIds[] = self::requireString($row, 'id');
        }

        $rolesByUser = $this->fetchRoleIdsBatch($userIds);

        $users = [];
        foreach ($rows as $row) {
            $id = self::requireString($row, 'id');
            $users[] = $this->hydrateUser($row, $rolesByUser[$id] ?? []);
        }

        return $users;
    }

    public function assignRole(string $userId, string $roleId): void
    {
        $existing = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->select('user_id')
            ->where('user_id', '=', $userId)
            ->andWhere('role_id', '=', $roleId)
            ->first();

        if ($existing !== null) {
            return;
        }

        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->insert([
                'user_id' => $userId,
                'role_id' => $roleId,
            ]);
    }

    public function revokeRole(string $userId, string $roleId): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->where('user_id', '=', $userId)
            ->andWhere('role_id', '=', $roleId)
            ->delete();
    }

    /**
     * @return list<string>
     */
    private function fetchRoleIds(string $userId): array
    {
        $rows = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->select('role_id')
            ->where('user_id', '=', $userId)
            ->orderBy('role_id', 'ASC')
            ->get();

        $roleIds = [];
        foreach ($rows as $row) {
            $roleIds[] = self::requireString($row, 'role_id');
        }

        return $roleIds;
    }

    /**
     * @param list<string> $userIds
     * @return array<string, list<string>>
     */
    private function fetchRoleIdsBatch(array $userIds): array
    {
        $rows = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_USER_ROLES)
            ->select('user_id', 'role_id')
            ->where('user_id', 'IN', $userIds)
            ->orderBy('role_id', 'ASC')
            ->get();

        $grouped = [];
        foreach ($rows as $row) {
            $userId = self::requireString($row, 'user_id');
            $roleId = self::requireString($row, 'role_id');
            $grouped[$userId][] = $roleId;
        }

        return $grouped;
    }

    /**
     * @param array<string, mixed> $row
     * @param list<string> $roleIds
     */
    private function hydrateUser(array $row, array $roleIds): User
    {
        return new User(
            id: self::requireString($row, 'id'),
            username: self::requireString($row, 'username'),
            email: self::requireString($row, 'email'),
            active: self::requireBool($row, 'active'),
            roleIds: $roleIds,
            createdAt: self::parseDateTime(self::requireString($row, 'created_at')),
            updatedAt: self::parseDateTime(self::requireString($row, 'updated_at')),
            passwordHash: self::optionalString($row, 'password_hash'),
        );
    }

    private static function formatDateTime(DateTimeImmutable $value): string
    {
        return $value->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private static function parseDateTime(string $value): DateTimeImmutable
    {
        $utc = new DateTimeZone('UTC');
        $parsed = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, $utc);

        if ($parsed !== false) {
            return $parsed;
        }

        return new DateTimeImmutable($value, $utc);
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

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function optionalString(array $row, string $column): ?string
    {
        $value = $row[$column] ?? null;

        if ($value === null) {
            return null;
        }

        if (!is_string($value)) {
            throw new UserException(sprintf(
                'Expected nullable string column "%s", got "%s".',
                $column,
                get_debug_type($value),
            ));
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private static function requireBool(array $row, string $column): bool
    {
        $value = $row[$column] ?? null;

        if (is_bool($value)) {
            return $value;
        }

        if ($value === 1 || $value === '1') {
            return true;
        }

        if ($value === 0 || $value === '0') {
            return false;
        }

        throw new UserException(sprintf(
            'Expected boolean column "%s", got "%s".',
            $column,
            get_debug_type($value),
        ));
    }
}
