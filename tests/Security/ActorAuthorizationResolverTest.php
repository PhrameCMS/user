<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ActorAuthorizationResolverTest extends TestCase
{
    private DatabaseRoleRepository $roles;
    private DatabaseUserRepository $users;

    protected function setUp(): void
    {
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();
        $this->roles = new DatabaseRoleRepository($connection);
        $this->users = new DatabaseUserRepository($connection);
    }

    #[DataProvider('permissionCoversProvider')]
    public function testPermissionCovers(string $granted, string $target, bool $expected): void
    {
        self::assertSame($expected, ActorAuthorizationResolver::permissionCovers($granted, $target));
    }

    /**
     * @return iterable<string, array{0: string, 1: string, 2: bool}>
     */
    public static function permissionCoversProvider(): iterable
    {
        yield 'wildcard covers wildcard' => ['*', '*', true];
        yield 'wildcard covers prefix wildcard' => ['*', 'entity.content.*', true];
        yield 'wildcard covers concrete permission' => ['*', 'user.admin', true];
        yield 'prefix wildcard cannot cover global wildcard' => ['entity.*', '*', false];
        yield 'concrete cannot cover global wildcard' => ['user.admin', '*', false];
        yield 'identical prefix wildcard covers itself' => ['entity.content.*', 'entity.content.*', true];
        yield 'broader prefix wildcard covers narrower prefix wildcard' => ['entity.*', 'entity.content.*', true];
        yield 'single-char prefix wildcard covers child prefix wildcard' => ['a.*', 'a.b.*', true];
        yield 'single-char prefix wildcard respects dot boundary' => ['a.*', 'ab.*', false];
        yield 'prefix wildcard respects dot boundary for prefix targets' => ['entity.content.*', 'entity.content_type.*', false];
        yield 'narrower prefix wildcard does not cover broader prefix wildcard' => ['entity.content.*', 'entity.*', false];
        yield 'concrete permission does not cover prefix wildcard' => ['entity.content.read', 'entity.content.*', false];
        yield 'bare prefix concrete does not cover prefix wildcard' => ['entity', 'entity.*', false];
        yield 'prefix wildcard covers matching concrete permission' => ['entity.content.*', 'entity.content.read', true];
        yield 'prefix wildcard does not cover sibling concrete permission' => ['entity.content.*', 'entity.content_type.read', false];
        yield 'concrete covers identical concrete' => ['user.write', 'user.write', true];
        yield 'concrete does not cover different concrete' => ['user.write', 'user.admin', false];
        yield 'invalid granted pattern covers nothing' => ['entity.*.read', 'entity.content.read', false];
        yield 'invalid granted wildcard covers nothing' => ['entity..*', 'entity..*', false];
        yield 'prefix wildcard does not cover invalid wildcard target' => ['entity.*', 'entity..*', false];
        yield 'prefix wildcard does not cover leading-dot wildcard target' => ['entity.*', '.*', false];
    }

    public function testPermissionsCoverAndUncoveredPermissions(): void
    {
        self::assertTrue(ActorAuthorizationResolver::permissionsCover(['user.write'], []));
        self::assertSame([], ActorAuthorizationResolver::uncoveredPermissions(['user.write'], []));

        self::assertTrue(ActorAuthorizationResolver::permissionsCover(
            ['user.write', 'entity.*'],
            ['user.write', 'entity.content.*', 'entity.content.article.read'],
        ));

        self::assertFalse(ActorAuthorizationResolver::permissionsCover(
            ['user.write', 'entity.content.*'],
            ['user.write', 'entity.content.read', 'user.admin', 'entity.*', 'user.admin'],
        ));
        self::assertSame(
            ['user.admin', 'entity.*'],
            ActorAuthorizationResolver::uncoveredPermissions(
                ['user.write', 'entity.content.*'],
                ['user.write', 'entity.content.read', 'user.admin', 'entity.*', 'user.admin'],
            ),
        );
    }

    public function testResolveUserRolePermissionsSkipsMissingRolesDeduplicatesAndIgnoresInactiveFlag(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-a', 'a', 'A', ['entity.read', 'entity.write']));
        $this->roles->save(new Role('role-b', 'b', 'B', ['entity.write', 'user.admin']));

        $inactiveUser = new User(
            id: 'usr-inactive',
            username: 'inactive',
            email: 'inactive@example.com',
            active: false,
            roleIds: ['role-missing', 'role-a', 'role-a', 'role-b'],
            createdAt: $now,
            updatedAt: $now,
        );

        self::assertSame(
            ['entity.read', 'entity.write', 'user.admin'],
            ActorAuthorizationResolver::resolveUserRolePermissions($inactiveUser, $this->roles),
        );
    }

    public function testAssertActorDominatesUserEnforcesDominanceAllowsSystemAndRejectsInactiveCaller(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-super', 'super', 'Super', ['*']));
        $this->roles->save(new Role('role-writer', 'writer', 'Writer', ['user.write']));

        $inactiveSuper = new User('usr-super-off', 'super_off', 'so@example.com', false, ['role-super'], $now, $now);
        $rolelessUser = new User('usr-plain', 'plain', 'p@example.com', true, [], $now, $now);
        $inactiveCallerUser = new User('usr-caller-off', 'caller_off', 'co@example.com', false, ['role-super'], $now, $now);
        $this->users->save($inactiveSuper);
        $this->users->save($rolelessUser);
        $this->users->save($inactiveCallerUser);

        // Trusted System actor bypasses dominance check
        $systemActor = new AuthenticatedActor('system', ActorType::System);
        ActorAuthorizationResolver::assertActorDominatesUser(
            $systemActor,
            $inactiveSuper,
            $this->roles,
            $this->users,
            'user.update',
            ['user.write'],
        );

        // Lower-privileged caller cannot dominate inactive super-admin (and error does not leak target permissions)
        $writerAgent = new AuthenticatedActor('tok-writer', ActorType::Agent, scopes: ['user.write']);
        try {
            ActorAuthorizationResolver::assertActorDominatesUser(
                $writerAgent,
                $inactiveSuper,
                $this->roles,
                $this->users,
                'user.update',
                ['user.write'],
            );
            self::fail('Expected AuthorizationException when writer targets inactive super-admin.');
        } catch (AuthorizationException $e) {
            self::assertSame('tok-writer', $e->actorId());
            self::assertSame('user.update', $e->operation());
            self::assertSame(['user.write'], $e->requiredPermissions());
            self::assertStringNotContainsString('*', $e->getMessage());
        }

        // Inactive human caller is still denied even when targeting a role-less user
        $inactiveCaller = new AuthenticatedActor('usr-caller-off', ActorType::Human, roleIds: ['role-super']);
        try {
            ActorAuthorizationResolver::assertActorDominatesUser(
                $inactiveCaller,
                $rolelessUser,
                $this->roles,
                $this->users,
                'user.update',
                ['user.write'],
            );
            self::fail('Expected AuthorizationException for inactive human caller.');
        } catch (AuthorizationException $e) {
            self::assertStringContainsString('inactive', $e->getMessage());
        }
    }

    public function testAssertActorCoversPermissionsEnforcesSubsetAllowsSystemAndRespectsDisclosureFlag(): void
    {
        $now = new DateTimeImmutable('2026-12-11T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-mgr', 'mgr', 'Manager', ['role.admin', 'entity.*']));
        $this->users->save(new User('usr-mgr', 'mgr', 'mgr@example.com', true, ['role-mgr'], $now, $now));
        $this->users->save(new User('usr-off', 'off', 'off@example.com', false, ['role-mgr'], $now, $now));

        // Trusted System bypasses
        ActorAuthorizationResolver::assertActorCoversPermissions(
            new AuthenticatedActor('system', ActorType::System),
            ['*'],
            $this->roles,
            $this->users,
            'role.create',
            ['role.admin'],
        );

        // Active human with entity.* covers narrower wildcards and concrete permissions
        $mgr = new AuthenticatedActor('usr-mgr', ActorType::Human);
        ActorAuthorizationResolver::assertActorCoversPermissions(
            $mgr,
            ['entity.content.*', 'entity.content.article.read'],
            $this->roles,
            $this->users,
            'role.create',
            ['role.admin'],
        );

        // Uncovered permissions with discloseUncovered: true lists the rejected permissions
        try {
            ActorAuthorizationResolver::assertActorCoversPermissions(
                $mgr,
                ['entity.content.read', '*', 'user.admin'],
                $this->roles,
                $this->users,
                'role.create',
                ['role.admin'],
                discloseUncovered: true,
            );
            self::fail('Expected AuthorizationException for uncovered permissions.');
        } catch (AuthorizationException $e) {
            self::assertStringContainsString('*', $e->getMessage());
            self::assertStringContainsString('user.admin', $e->getMessage());
        }

        // Uncovered permissions with discloseUncovered: false omits target role permissions
        try {
            ActorAuthorizationResolver::assertActorCoversPermissions(
                $mgr,
                ['*', 'secret.perm'],
                $this->roles,
                $this->users,
                'user.assign_role',
                ['user.admin'],
                discloseUncovered: false,
            );
            self::fail('Expected AuthorizationException without disclosure.');
        } catch (AuthorizationException $e) {
            self::assertStringNotContainsString('secret.perm', $e->getMessage());
            self::assertStringNotContainsString('*', $e->getMessage());
        }

        // Inactive human caller is rejected even for empty requested permissions
        $inactive = new AuthenticatedActor('usr-off', ActorType::Human, roleIds: ['role-mgr']);
        try {
            ActorAuthorizationResolver::assertActorCoversPermissions(
                $inactive,
                [],
                $this->roles,
                $this->users,
                'role.create',
                ['role.admin'],
            );
            self::fail('Expected AuthorizationException for inactive human caller.');
        } catch (AuthorizationException $e) {
            self::assertStringContainsString('inactive', $e->getMessage());
        }
    }
}
