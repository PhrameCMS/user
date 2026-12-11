<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\OperationSupport;
use PHPUnit\Framework\TestCase;

final class OperationSupportTest extends TestCase
{
    public function testExtractPermissionListValidatesSyntaxPreservesIndicesAndDeduplicates(): void
    {
        self::assertSame([], OperationSupport::extractPermissionList([], 'permissions'));
        self::assertSame(
            ['*', 'user.read', 'entity.content.*'],
            OperationSupport::extractPermissionList(
                ['permissions' => ['*', 'user.read', 'user.read', 'entity.content.*']],
                'permissions',
                required: true,
            ),
        );
        self::assertTrue(array_is_list(OperationSupport::extractPermissionList(
            ['permissions' => ['user.read', 'user.read', 'entity.read']],
            'permissions',
        )));

        $invalidCases = [
            ['/scopes', 'required', static fn(): array => OperationSupport::extractPermissionList([], 'scopes', required: true)],
            ['/scopes', 'type', static fn(): array => OperationSupport::extractPermissionList(['scopes' => 'user.read'], 'scopes')],
            ['/scopes', 'type', static fn(): array => OperationSupport::extractPermissionList(['scopes' => ['a' => 'user.read']], 'scopes')],
            ['/scopes/0', 'minLength', static fn(): array => OperationSupport::extractPermissionList(['scopes' => [123]], 'scopes')],
            ['/scopes/0', 'minLength', static fn(): array => OperationSupport::extractPermissionList(['scopes' => ['   ']], 'scopes')],
            ['/permissions/2', 'format', static fn(): array => OperationSupport::extractPermissionList(['permissions' => ['user.read', 'user.read', 'entity.*.read']], 'permissions')],
            ['/scopes/0', 'format', static fn(): array => OperationSupport::extractPermissionList(['scopes' => ['user..read']], 'scopes')],
            ['/scopes/0', 'format', static fn(): array => OperationSupport::extractPermissionList(['scopes' => ['user. read']], 'scopes')],
        ];

        foreach ($invalidCases as [$expectedPath, $expectedKeyword, $call]) {
            try {
                $call();
                self::fail(sprintf('Expected ValidationException at "%s".', $expectedPath));
            } catch (ValidationException $e) {
                $errors = $e->validationResult()->errors;
                self::assertNotEmpty($errors);
                self::assertSame($expectedPath, $errors[0]->path);
                self::assertSame($expectedKeyword, $errors[0]->keyword);
            }
        }
    }

    public function testCollectPrivilegedRoleIdsPaginatesAcrossMultipleBatches(): void
    {
        $roles = [];
        for ($i = 1; $i <= OperationSupport::MAX_LIMIT; $i++) {
            $roles[] = new Role(
                id: sprintf('role-basic-%03d', $i),
                name: sprintf('basic_%03d', $i),
                label: 'Basic ' . $i,
                permissions: ['entity.read'],
            );
        }
        // Privileged role sits on page 2 (offset === MAX_LIMIT)
        $roles[] = new Role('role-admin-p2', 'admin_p2', 'Admin Page 2', ['user.admin']);

        $listCalls = [];
        $repo = $this->createRoleRepo($roles, static function (int $limit, int $offset) use (&$listCalls): void {
            $listCalls[] = [$limit, $offset];
        });
        $privileged = OperationSupport::collectPrivilegedRoleIds($repo, 'user.admin');

        self::assertSame(['role-admin-p2' => true], $privileged);
        self::assertSame([
            [OperationSupport::MAX_LIMIT, 0],
            [OperationSupport::MAX_LIMIT, OperationSupport::MAX_LIMIT],
        ], $listCalls);
    }

    public function testHasAnotherActiveUserWithAnyRoleShortCircuitsOnEmptyPrivilegedSet(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $listCalls = [];
        $repo = $this->createUserRepo([
            new User('usr-1', 'u1', 'u1@example.com', true, ['role-admin'], $now, $now),
        ], static function (int $limit, int $offset) use (&$listCalls): void {
            $listCalls[] = [$limit, $offset];
        });

        self::assertFalse(OperationSupport::hasAnotherActiveUserWithAnyRole($repo, [], 'usr-other'));
        self::assertSame([], $listCalls);
    }

    public function testHasAnotherActiveUserWithAnyRoleContinuesPastInactiveAndExcludedUsers(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));

        // Inactive admin first, active admin second -> must continue, not break
        $inactiveFirstRepo = $this->createUserRepo([
            new User('usr-inactive-admin', 'inactive_admin', 'ia@example.com', false, ['role-admin'], $now, $now),
            new User('usr-active-admin', 'active_admin', 'aa@example.com', true, ['role-admin'], $now, $now),
        ]);
        self::assertTrue(OperationSupport::hasAnotherActiveUserWithAnyRole(
            $inactiveFirstRepo,
            ['role-admin' => true],
            'usr-excluded',
        ));

        // Excluded active admin first, second active admin after -> must continue, not break
        $excludedFirstRepo = $this->createUserRepo([
            new User('usr-excluded', 'excluded', 'ex@example.com', true, ['role-admin'], $now, $now),
            new User('usr-other-admin', 'other_admin', 'oa@example.com', true, ['role-admin'], $now, $now),
        ]);
        self::assertTrue(OperationSupport::hasAnotherActiveUserWithAnyRole(
            $excludedFirstRepo,
            ['role-admin' => true],
            'usr-excluded',
        ));
    }

    public function testHasAnotherActiveUserWithAnyRolePaginatesAcrossMultipleBatches(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $users = [];
        for ($i = 1; $i <= OperationSupport::MAX_LIMIT; $i++) {
            $users[] = new User(
                id: sprintf('usr-basic-%03d', $i),
                username: sprintf('basic_%03d', $i),
                email: sprintf('basic_%03d@example.com', $i),
                active: true,
                roleIds: ['role-viewer'],
                createdAt: $now,
                updatedAt: $now,
            );
        }
        // Another active admin appears on page 2 (offset === MAX_LIMIT)
        $users[] = new User('usr-admin-p2', 'admin_p2', 'admin_p2@example.com', true, ['role-admin'], $now, $now);

        $listCalls = [];
        $repo = $this->createUserRepo($users, static function (int $limit, int $offset) use (&$listCalls): void {
            $listCalls[] = [$limit, $offset];
        });
        self::assertTrue(OperationSupport::hasAnotherActiveUserWithAnyRole(
            $repo,
            ['role-admin' => true],
            'usr-self',
        ));
        self::assertSame([
            [OperationSupport::MAX_LIMIT, 0],
            [OperationSupport::MAX_LIMIT, OperationSupport::MAX_LIMIT],
        ], $listCalls);
    }

    public function testWouldLockOutActiveRolePermissionHandlesUnassignedRoleInactiveOrderingAndPagination(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $singleAdminRole = $this->createRoleRepo([
            new Role('role-admin', 'admin', 'Admin', ['*']),
            new Role('role-viewer', 'viewer', 'Viewer', ['entity.read']),
        ]);
        $twoAdminRoles = $this->createRoleRepo([
            new Role('role-admin', 'admin', 'Admin', ['*']),
            new Role('role-role-admin', 'role_admin', 'Role Admin', ['role.admin']),
            new Role('role-viewer', 'viewer', 'Viewer', ['entity.read']),
        ]);

        // 1. Unassigned privileged role (no active user relies on it) does NOT cause lockout
        $unassignedUsers = $this->createUserRepo([
            new User('usr-inactive', 'inactive', 'in@example.com', false, ['role-admin'], $now, $now),
            new User('usr-viewer', 'viewer', 'v@example.com', true, ['role-viewer'], $now, $now),
        ]);
        self::assertFalse(OperationSupport::wouldLockOutActiveRolePermission(
            $singleAdminRole,
            $unassignedUsers,
            'role-admin',
            'role.admin',
        ));

        // 2. Inactive user first, active target-role user second -> must continue and detect lockout
        $inactiveThenTarget = $this->createUserRepo([
            new User('usr-inactive', 'inactive', 'in@example.com', false, ['role-viewer'], $now, $now),
            new User('usr-active-admin', 'active', 'a@example.com', true, ['role-admin'], $now, $now),
        ]);
        self::assertTrue(OperationSupport::wouldLockOutActiveRolePermission(
            $singleAdminRole,
            $inactiveThenTarget,
            'role-admin',
            'role.admin',
        ));

        // 3. Inactive user first, active user with ANOTHER privileged role second -> no lockout
        $inactiveThenBackup = $this->createUserRepo([
            new User('usr-inactive', 'inactive', 'in@example.com', false, ['role-admin'], $now, $now),
            new User('usr-target', 'target', 't@example.com', true, ['role-admin'], $now, $now),
            new User('usr-backup', 'backup', 'b@example.com', true, ['role-role-admin'], $now, $now),
        ]);
        self::assertFalse(OperationSupport::wouldLockOutActiveRolePermission(
            $twoAdminRoles,
            $inactiveThenBackup,
            'role-admin',
            'role.admin',
        ));

        // 4. Multi-page pagination: target role user sits on page 2 -> must detect lockout
        $page2TargetUsers = [];
        for ($i = 1; $i <= OperationSupport::MAX_LIMIT; $i++) {
            $page2TargetUsers[] = new User(
                id: sprintf('usr-p1-%03d', $i),
                username: sprintf('p1_%03d', $i),
                email: sprintf('p1_%03d@example.com', $i),
                active: true,
                roleIds: ['role-viewer'],
                createdAt: $now,
                updatedAt: $now,
            );
        }
        $page2TargetUsers[] = new User('usr-p2-admin', 'p2_admin', 'p2@example.com', true, ['role-admin'], $now, $now);

        $page2TargetCalls = [];
        $page2TargetRepo = $this->createUserRepo($page2TargetUsers, static function (int $limit, int $offset) use (&$page2TargetCalls): void {
            $page2TargetCalls[] = [$limit, $offset];
        });
        self::assertTrue(OperationSupport::wouldLockOutActiveRolePermission(
            $singleAdminRole,
            $page2TargetRepo,
            'role-admin',
            'role.admin',
        ));
        self::assertSame([
            [OperationSupport::MAX_LIMIT, 0],
            [OperationSupport::MAX_LIMIT, OperationSupport::MAX_LIMIT],
        ], $page2TargetCalls);

        // 5. Multi-page pagination: target role user on page 1, backup privileged user on page 2 -> no lockout
        $page2BackupUsers = [
            new User('usr-p1-target', 'p1_target', 'p1t@example.com', true, ['role-admin'], $now, $now),
        ];
        for ($i = 2; $i <= OperationSupport::MAX_LIMIT; $i++) {
            $page2BackupUsers[] = new User(
                id: sprintf('usr-p1b-%03d', $i),
                username: sprintf('p1b_%03d', $i),
                email: sprintf('p1b_%03d@example.com', $i),
                active: true,
                roleIds: ['role-viewer'],
                createdAt: $now,
                updatedAt: $now,
            );
        }
        $page2BackupUsers[] = new User('usr-p2-backup', 'p2_backup', 'p2b@example.com', true, ['role-role-admin'], $now, $now);

        $page2BackupCalls = [];
        $page2BackupRepo = $this->createUserRepo($page2BackupUsers, static function (int $limit, int $offset) use (&$page2BackupCalls): void {
            $page2BackupCalls[] = [$limit, $offset];
        });
        self::assertFalse(OperationSupport::wouldLockOutActiveRolePermission(
            $twoAdminRoles,
            $page2BackupRepo,
            'role-admin',
            'role.admin',
        ));
        self::assertSame([
            [OperationSupport::MAX_LIMIT, 0],
            [OperationSupport::MAX_LIMIT, OperationSupport::MAX_LIMIT],
        ], $page2BackupCalls);
    }

    /**
     * @param list<Role> $roles
     * @param (callable(int, int): void)|null $onList
     */
    private function createRoleRepo(array $roles, ?callable $onList = null): RoleRepositoryInterface
    {
        return new class ($roles, $onList) implements RoleRepositoryInterface {
            /** @var (callable(int, int): void)|null */
            private $onList;

            /**
             * @param list<Role> $roles
             * @param (callable(int, int): void)|null $onList
             */
            public function __construct(
                private readonly array $roles,
                ?callable $onList,
            ) {
                $this->onList = $onList;
            }

            public function findById(string $id): ?Role
            {
                foreach ($this->roles as $role) {
                    if ($role->id === $id) {
                        return $role;
                    }
                }

                return null;
            }

            public function findByName(string $name): ?Role
            {
                foreach ($this->roles as $role) {
                    if ($role->name === $name) {
                        return $role;
                    }
                }

                return null;
            }

            public function list(int $limit = 50, int $offset = 0): array
            {
                if ($this->onList !== null) {
                    ($this->onList)($limit, $offset);
                }

                return array_slice($this->roles, $offset, $limit);
            }

            public function save(Role $role): void {}

            public function delete(string $id): void {}

            public function countAssignedUsers(string $roleId): int
            {
                return 0;
            }
        };
    }

    /**
     * @param list<User> $users
     * @param (callable(int, int): void)|null $onList
     */
    private function createUserRepo(array $users, ?callable $onList = null): UserRepositoryInterface
    {
        return new class ($users, $onList) implements UserRepositoryInterface {
            /** @var (callable(int, int): void)|null */
            private $onList;

            /**
             * @param list<User> $users
             * @param (callable(int, int): void)|null $onList
             */
            public function __construct(
                private readonly array $users,
                ?callable $onList,
            ) {
                $this->onList = $onList;
            }

            public function findById(string $id): ?User
            {
                foreach ($this->users as $user) {
                    if ($user->id === $id) {
                        return $user;
                    }
                }

                return null;
            }

            public function findByUsername(string $username): ?User
            {
                foreach ($this->users as $user) {
                    if ($user->username === $username) {
                        return $user;
                    }
                }

                return null;
            }

            public function findByEmail(string $email): ?User
            {
                foreach ($this->users as $user) {
                    if ($user->email === $email) {
                        return $user;
                    }
                }

                return null;
            }

            public function list(int $limit = 50, int $offset = 0): array
            {
                if ($this->onList !== null) {
                    ($this->onList)($limit, $offset);
                }

                return array_slice($this->users, $offset, $limit);
            }

            public function save(User $user): void {}

            public function assignRole(string $userId, string $roleId): void {}

            public function revokeRole(string $userId, string $roleId): void {}
        };
    }
}
