<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Operation;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Database\Driver\DbalConnection;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Operation\RoleDeleteOperation;
use PhrameCms\User\Operation\RoleUpdateOperation;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\RbacPolicyEnforcer;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Container\ContainerInterface;
use Throwable;

final class RoleUpdateAndDeleteOperationTest extends TestCase
{
    public function testRoleUpdateLabelPermissionsDryRunDeduplicationAndAudit(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $audits = $this->getService($container, AuditRepositoryInterface::class);
        $validator = new JsonSchemaValidator();

        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.read']));
        $admin = new AuthenticatedActor('tok-role-admin', ActorType::Agent, scopes: ['role.admin', 'entity.read', 'entity.content.*']);

        // 1. Dry-run update returns structured before/after diff and does NOT persist
        $dryRun = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => 'role-editor',
                'label' => '  Content Editor  ',
                'permissions' => ['entity.read', 'entity.content.*', 'entity.read'],
            ],
            context: new ExecutionContext($admin, 'corr-role-upd-dry', dryRun: true),
        ));

        self::assertTrue($dryRun->dryRun);
        self::assertTrue($validator->validate($dryRun->data, $registry->get('role.update')->metadata()->outputSchema)->isValid());
        self::assertFalse($dryRun->data['updated']);
        self::assertSame('role:role-editor', $dryRun->target);
        self::assertSame([
            'id' => 'role-editor',
            'name' => 'editor',
            'label' => 'Editor',
            'permissions' => ['entity.read'],
        ], $dryRun->diff['before'] ?? null);
        self::assertSame([
            'id' => 'role-editor',
            'name' => 'editor',
            'label' => 'Content Editor',
            'permissions' => ['entity.read', 'entity.content.*'],
        ], $dryRun->diff['after'] ?? null);
        self::assertNotSame($dryRun->beforeHash, $dryRun->afterHash);
        self::assertSame('Editor', $roles->findById('role-editor')?->label);

        // 2. Live update persists trimmed label and deduplicated valid permissions
        $live = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => 'role-editor',
                'label' => '  Content Editor  ',
                'permissions' => ['entity.read', 'entity.content.*', 'entity.read'],
            ],
            context: new ExecutionContext($admin, 'corr-role-upd-live'),
        ));

        self::assertFalse($live->dryRun);
        self::assertTrue($live->data['updated']);
        $stored = $roles->findById('role-editor');
        self::assertNotNull($stored);
        self::assertSame('editor', $stored->name);
        self::assertSame('Content Editor', $stored->label);
        self::assertSame(['entity.read', 'entity.content.*'], $stored->permissions);

        // 3. No-op update sets updated: false and preserves hashes
        $noop = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => 'role-editor',
                'label' => 'Content Editor',
                'permissions' => ['entity.read', 'entity.content.*'],
            ],
            context: new ExecutionContext($admin, 'corr-role-upd-noop'),
        ));
        self::assertFalse($noop->data['updated']);
        self::assertSame($noop->beforeHash, $noop->afterHash);

        // 4. Label-only update leaves permissions intact
        $labelOnly = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => 'role-editor',
                'label' => 'Senior Editor',
            ],
            context: new ExecutionContext($admin, 'corr-role-upd-label'),
        ));
        self::assertTrue($labelOnly->data['updated']);
        self::assertSame('Senior Editor', $roles->findById('role-editor')?->label);
        self::assertSame(['entity.read', 'entity.content.*'], $roles->findById('role-editor')?->permissions);

        // 5. Permissions-only update leaves label intact (including clearing to [])
        $permsOnly = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => 'role-editor',
                'permissions' => [],
            ],
            context: new ExecutionContext($admin, 'corr-role-upd-perms'),
        ));
        self::assertTrue($permsOnly->data['updated']);
        self::assertSame('Senior Editor', $roles->findById('role-editor')?->label);
        self::assertSame([], $roles->findById('role-editor')?->permissions);

        $auditRecords = $audits->recent(limit: 20, operation: 'role.update');
        self::assertCount(5, $auditRecords);
    }

    public function testRoleUpdatePermissionSyntaxValidation(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $roles->save(new Role('role-test', 'test', 'Test', []));

        $admin = new AuthenticatedActor('tok-role-admin', ActorType::Agent, scopes: ['role.admin']);

        // Valid permission syntaxes
        foreach (['*', 'user.*', 'entity.content.*', 'role.admin', 'entity.content.article.read_published'] as $valid) {
            self::assertTrue(RbacPolicyEnforcer::isValidPermission($valid), sprintf('Expected "%s" to be valid.', $valid));
        }

        // Invalid permission syntaxes must fail with ValidationException at /permissions/0
        $invalidPermissions = [
            '',
            '   ',
            '.*',
            '**',
            'user..read',
            '.user.read',
            'user.read.',
            'user.*.read',
            'entity.content.art*',
            'user.*.*',
            'user read',
            "user.read\t",
        ];

        foreach ($invalidPermissions as $invalid) {
            self::assertFalse(RbacPolicyEnforcer::isValidPermission($invalid), sprintf('Expected "%s" to be invalid.', $invalid));

            try {
                $bus->execute(new OperationRequest(
                    operation: 'role.update',
                    input: [
                        'role_id' => 'role-test',
                        'permissions' => [$invalid],
                    ],
                    context: new ExecutionContext($admin, 'corr-bad-perm'),
                ));
                self::fail(sprintf('Expected ValidationException for invalid permission "%s".', $invalid));
            } catch (ValidationException $e) {
                self::assertArrayHasKey('/permissions/0', $e->validationResult()->errorsByPath());
            }
        }
    }

    public function testRoleUpdateAndDeleteAdminLockoutAndInUseGuardrails(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $audits = $this->getService($container, AuditRepositoryInterface::class);
        $validator = new JsonSchemaValidator();
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role('role-role-admin', 'role_admin', 'Role Admin', ['role.admin']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));
        $roles->save(new Role('role-obsolete', 'obsolete', 'Obsolete', ['entity.read']));

        $users->save(new User('usr-admin-1', 'admin1', 'admin1@example.com', true, ['role-admin'], $now, $now));
        $users->save(new User('usr-inactive-radmin', 'inactive_radmin', 'ir@example.com', false, ['role-role-admin'], $now, $now));
        $users->save(new User('usr-ed-1', 'ed1', 'ed1@example.com', true, ['role-editor'], $now, $now));
        $users->save(new User('usr-ed-2', 'ed2', 'ed2@example.com', true, ['role-editor'], $now, $now));

        $adminActor = new AuthenticatedActor('usr-admin-1', ActorType::Human, roleIds: ['role-admin']);

        // 1. Cannot strip '*' / 'role.admin' from the last active admin role (inactive user on role-role-admin does not count!)
        $this->assertThrows(UserException::class, static function () use ($bus, $adminActor): void {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-admin', 'permissions' => ['entity.read']],
                context: new ExecutionContext($adminActor, 'corr-lockout-upd', dryRun: true),
            ));
        });

        // Updating ONLY the label of the last admin role IS allowed
        $labelUpdated = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-admin', 'label' => 'Super Administrator'],
            context: new ExecutionContext($adminActor, 'corr-admin-label-ok'),
        ));
        self::assertTrue($labelUpdated->data['updated']);
        self::assertSame('Super Administrator', $roles->findById('role-admin')?->label);

        // Updating permissions while RETAINING role.admin access IS allowed
        $stillAdmin = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-admin', 'permissions' => ['*', 'audit.read']],
            context: new ExecutionContext($adminActor, 'corr-admin-retain-ok'),
        ));
        self::assertTrue($stillAdmin->data['updated']);

        // 2. role.delete refuses deleting the last active admin role (error includes assigned user count AND lockout reason)
        try {
            $bus->execute(new OperationRequest(
                operation: 'role.delete',
                input: ['role_id' => 'role-admin'],
                context: new ExecutionContext($adminActor, 'corr-del-admin-block'),
            ));
            self::fail('Expected UserException when deleting last active admin role.');
        } catch (UserException $e) {
            self::assertStringContainsString('1 user(s)', $e->getMessage());
            self::assertStringContainsString('role.admin', $e->getMessage());
        }

        // 3. role.delete refuses deleting an in-use non-admin role and includes the exact assigned user count (2)
        try {
            $bus->execute(new OperationRequest(
                operation: 'role.delete',
                input: ['role_id' => 'role-editor'],
                context: new ExecutionContext($adminActor, 'corr-del-inuse-block', dryRun: true),
            ));
            self::fail('Expected UserException when deleting role assigned to 2 users.');
        } catch (UserException $e) {
            self::assertStringContainsString('2 user(s)', $e->getMessage());
        }

        // 4. role.delete refuses deleting a role assigned only to an inactive user (still assigned to 1 user)
        try {
            $bus->execute(new OperationRequest(
                operation: 'role.delete',
                input: ['role_id' => 'role-role-admin'],
                context: new ExecutionContext($adminActor, 'corr-del-inactive-assigned'),
            ));
            self::fail('Expected UserException when deleting role assigned to an inactive user.');
        } catch (UserException $e) {
            self::assertStringContainsString('1 user(s)', $e->getMessage());
        }

        // 5. Adding an active user with role-role-admin alone still blocks stripping '*' because user.admin would be locked out
        $users->save(new User('usr-radmin-active', 'radmin_active', 'ra@example.com', true, ['role-role-admin'], $now, $now));
        try {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-admin', 'permissions' => ['entity.read']],
                context: new ExecutionContext($adminActor, 'corr-user-admin-lockout-block', dryRun: true),
            ));
            self::fail('Expected UserException when stripping last active user.admin permission.');
        } catch (UserException $e) {
            self::assertStringContainsString('user.admin', $e->getMessage());
        }

        // Once another active user holds user.admin as well, stripping '*' from role-admin is STILL blocked
        // because role-admin is the last active role granting super-admin wildcard '*' access
        $roles->save(new Role('role-user-admin', 'user_admin', 'User Admin', ['user.admin']));
        $users->save(new User('usr-uadmin-active', 'uadmin_active', 'ua@example.com', true, ['role-user-admin'], $now, $now));

        try {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-admin', 'permissions' => ['entity.read']],
                context: new ExecutionContext($adminActor, 'corr-wildcard-lockout-block', dryRun: true),
            ));
            self::fail('Expected UserException when stripping last active wildcard "*" role.');
        } catch (UserException $e) {
            self::assertStringContainsString('wildcard "*"', $e->getMessage());
        }

        // Once a second active user holds another '*' role, role-admin can drop wildcard without lockout
        $roles->save(new Role('role-super-backup', 'super_backup', 'Super Backup', ['*']));
        $users->save(new User('usr-super-backup', 'super_backup', 'sb@example.com', true, ['role-super-backup'], $now, $now));

        $downgraded = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-admin', 'permissions' => ['entity.read']],
            context: new ExecutionContext($adminActor, 'corr-downgrade-ok'),
        ));
        self::assertTrue($downgraded->data['updated']);
        self::assertSame(['entity.read'], $roles->findById('role-admin')?->permissions);

        // Deactivate backup super-admin so role-user-admin is the last active user.admin role; stripping user.admin is blocked
        $users->save(new User('usr-super-backup', 'super_backup', 'sb@example.com', false, ['role-super-backup'], $now, $now));

        $superAgent = new AuthenticatedActor('tok-super', ActorType::Agent, scopes: ['*']);
        try {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-user-admin', 'permissions' => ['entity.read']],
                context: new ExecutionContext($superAgent, 'corr-last-uadmin-role-block'),
            ));
            self::fail('Expected UserException when stripping user.admin from last active user-admin role.');
        } catch (UserException $e) {
            self::assertStringContainsString('user.admin', $e->getMessage());
        }

        // 6. Dry-run delete on unassigned role returns before/after diff and does NOT delete
        $radminActor = new AuthenticatedActor('usr-radmin-active', ActorType::Human, roleIds: ['role-role-admin']);
        $dryDel = $bus->execute(new OperationRequest(
            operation: 'role.delete',
            input: ['role_id' => 'role-obsolete'],
            context: new ExecutionContext($radminActor, 'corr-del-dry', dryRun: true),
        ));
        self::assertTrue($dryDel->dryRun);
        self::assertTrue($validator->validate($dryDel->data, $registry->get('role.delete')->metadata()->outputSchema)->isValid());
        self::assertFalse($dryDel->data['deleted']);
        self::assertSame('role:role-obsolete', $dryDel->target);
        self::assertSame([
            'id' => 'role-obsolete',
            'name' => 'obsolete',
            'label' => 'Obsolete',
            'permissions' => ['entity.read'],
        ], $dryDel->diff['before'] ?? null);
        self::assertIsArray($dryDel->diff);
        self::assertArrayHasKey('after', $dryDel->diff);
        self::assertNull($dryDel->diff['after']);
        self::assertNotNull($dryDel->beforeHash);
        self::assertNull($dryDel->afterHash);
        self::assertNotNull($roles->findById('role-obsolete'));

        // 7. Live delete removes unassigned role cleanly
        $liveDel = $bus->execute(new OperationRequest(
            operation: 'role.delete',
            input: ['role_id' => 'role-obsolete'],
            context: new ExecutionContext($radminActor, 'corr-del-live'),
        ));
        self::assertFalse($liveDel->dryRun);
        self::assertTrue($liveDel->data['deleted']);
        self::assertNull($roles->findById('role-obsolete'));

        $delAudits = $audits->recent(limit: 20, operation: 'role.delete');
        self::assertGreaterThanOrEqual(2, count($delAudits));
    }

    public function testRbacValidationAndMissingRoleErrors(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $registry = $this->getService($container, OperationRegistry::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $validator = new JsonSchemaValidator();

        $roles->save(new Role('role-x', 'x', 'X', ['entity.read']));

        $reader = new AuthenticatedActor('tok-read', ActorType::Agent, scopes: ['role.read']);
        $admin = new AuthenticatedActor('tok-admin', ActorType::Agent, scopes: ['role.admin']);

        // RBAC denials
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $reader): void {
            $bus->execute(new OperationRequest(
                'role.update',
                ['role_id' => 'role-x', 'label' => 'New'],
                new ExecutionContext($reader, 'c-deny-rupd'),
            ));
        });

        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $reader): void {
            $bus->execute(new OperationRequest(
                'role.delete',
                ['role_id' => 'role-x'],
                new ExecutionContext($reader, 'c-deny-rdel'),
            ));
        });

        // Missing role errors
        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'role.update',
                ['role_id' => 'role-missing', 'label' => 'New'],
                new ExecutionContext($admin, 'c-miss-rupd'),
            ));
        });

        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'role.delete',
                ['role_id' => 'role-missing'],
                new ExecutionContext($admin, 'c-miss-rdel'),
            ));
        });

        // Schema checks
        $updSchema = $registry->get('role.update')->metadata()->inputSchema;
        self::assertFalse($validator->validate(['label' => 'Only'], $updSchema)->isValid());
        self::assertFalse($validator->validate(['role_id' => 'r', 'extra' => 1], $updSchema)->isValid());

        $delSchema = $registry->get('role.delete')->metadata()->inputSchema;
        self::assertFalse($validator->validate([], $delSchema)->isValid());
        self::assertFalse($validator->validate(['role_id' => 'r', 'extra' => 1], $delSchema)->isValid());

        // Direct execute() validation errors
        $directUpdate = new RoleUpdateOperation($roles, $users);
        $directDelete = new RoleDeleteOperation($roles, $users);
        $ctx = new ExecutionContext($admin, 'c-direct');

        $invalidCases = [
            ['/', static fn(): mixed => $directUpdate->execute(['role_id' => 'role-x'], $ctx)],
            ['/role_id', static fn(): mixed => $directUpdate->execute(['role_id' => '', 'label' => 'X'], $ctx)],
            ['/label', static fn(): mixed => $directUpdate->execute(['role_id' => 'role-x', 'label' => '   '], $ctx)],
            ['/permissions', static fn(): mixed => $directUpdate->execute(['role_id' => 'role-x', 'permissions' => 'entity.read'], $ctx)],
            ['/permissions', static fn(): mixed => $directUpdate->execute(['role_id' => 'role-x', 'permissions' => ['a' => 'entity.read']], $ctx)],
            ['/permissions/0', static fn(): mixed => $directUpdate->execute(['role_id' => 'role-x', 'permissions' => [123]], $ctx)],
            ['/role_id', static fn(): mixed => $directDelete->execute(['role_id' => '   '], $ctx)],
        ];

        foreach ($invalidCases as [$expectedPath, $call]) {
            try {
                $call();
                self::fail(sprintf('Expected ValidationException at "%s".', $expectedPath));
            } catch (ValidationException $e) {
                self::assertArrayHasKey($expectedPath, $e->validationResult()->errorsByPath());
            }
        }
    }

    public function testSqliteIntegrationForRoleUpdateAndDelete(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('ext-pdo_sqlite is not loaded in this PHP environment.');
        }

        $clock = new FixedClock(new DateTimeImmutable('2026-12-07T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(DbalConnection::fromDsn('sqlite::memory:'), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role('role-temp', 'temp', 'Temp', ['entity.read']));
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));
        $users->save(new User('usr-u1', 'u1', 'u1@example.com', true, ['role-temp'], $now, $now));

        $admin = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);

        $bus->execute(new OperationRequest(
            'role.update',
            ['role_id' => 'role-temp', 'label' => 'Temporary Editor', 'permissions' => ['entity.content.*']],
            new ExecutionContext($admin, 'corr-sql-rupd'),
        ));
        $reloaded = $roles->findById('role-temp');
        self::assertNotNull($reloaded);
        self::assertSame('Temporary Editor', $reloaded->label);
        self::assertSame(['entity.content.*'], $reloaded->permissions);

        // Cannot delete while assigned to usr-u1
        self::assertSame(1, $roles->countAssignedUsers('role-temp'));
        $this->assertThrows(UserException::class, static function () use ($bus, $admin): void {
            $bus->execute(new OperationRequest(
                'role.delete',
                ['role_id' => 'role-temp'],
                new ExecutionContext($admin, 'corr-sql-rdel-block'),
            ));
        });

        // After revoking assignment, deletion succeeds
        $users->revokeRole('usr-u1', 'role-temp');
        $deleted = $bus->execute(new OperationRequest(
            'role.delete',
            ['role_id' => 'role-temp'],
            new ExecutionContext($admin, 'corr-sql-rdel-ok'),
        ));
        self::assertTrue($deleted->data['deleted']);
        self::assertNull($roles->findById('role-temp'));
    }

    public function testRoleUpdateEnforcesStrictSubsetPermissionAttenuation(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-radmin', 'radmin', 'Role Admin', ['role.admin']));
        $roles->save(new Role('role-ent-radmin', 'ent_radmin', 'Entity Role Admin', ['role.admin', 'entity.*']));
        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.read']));

        $users->save(new User('usr-super', 'super', 'super@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-radmin', 'radmin', 'ra@example.com', true, ['role-radmin'], $now, $now));
        $users->save(new User('usr-ent-radmin', 'ent_radmin', 'era@example.com', true, ['role-ent-radmin'], $now, $now));

        $humanRadmin = new AuthenticatedActor('usr-radmin', ActorType::Human, roleIds: ['role-radmin']);
        $humanEntRadmin = new AuthenticatedActor('usr-ent-radmin', ActorType::Human, roleIds: ['role-ent-radmin']);
        $superAdmin = new AuthenticatedActor('usr-super', ActorType::Human, roleIds: ['role-super']);

        // 1. role.admin-only human cannot add '*' or unowned permissions to ANY role (including their own!)
        foreach (['role-radmin', 'role-editor'] as $targetRoleId) {
            foreach ([['*'], ['role.admin', '*'], ['entity.write']] as $forbiddenPerms) {
                foreach ([false, true] as $dryRun) {
                    $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanRadmin, $targetRoleId, $forbiddenPerms, $dryRun): void {
                        $bus->execute(new OperationRequest(
                            operation: 'role.update',
                            input: ['role_id' => $targetRoleId, 'permissions' => $forbiddenPerms],
                            context: new ExecutionContext($humanRadmin, 'corr-rupd-attenuate-deny', dryRun: $dryRun),
                        ));
                    });
                }
            }
        }

        // 2. role.admin-only human CANNOT update label-only on a role holding permissions they do not dominate,
        //    but CAN update label-only on a role they DO dominate (e.g. role-radmin)
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanRadmin): void {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-editor', 'label' => 'Renamed Editor'],
                context: new ExecutionContext($humanRadmin, 'corr-rupd-label-deny'),
            ));
        });

        $radminLabelOnly = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-radmin', 'label' => 'Delegated Role Admin'],
            context: new ExecutionContext($humanRadmin, 'corr-rupd-own-label-ok'),
        ));
        self::assertTrue($radminLabelOnly->data['updated']);
        self::assertSame('Delegated Role Admin', $roles->findById('role-radmin')?->label);

        $labelOnly = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-editor', 'label' => 'Renamed Editor'],
            context: new ExecutionContext($humanEntRadmin, 'corr-rupd-label-ok'),
        ));
        self::assertTrue($labelOnly->data['updated']);
        self::assertSame('Renamed Editor', $roles->findById('role-editor')?->label);

        // 3. role.admin + entity.* actor CAN grant subset permissions, CANNOT grant user.admin or '*'
        $subsetUpdate = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-editor', 'permissions' => ['entity.content.*', 'entity.content.article.read']],
            context: new ExecutionContext($humanEntRadmin, 'corr-rupd-subset-ok'),
        ));
        self::assertTrue($subsetUpdate->data['updated']);

        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanEntRadmin): void {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-editor', 'permissions' => ['entity.content.*', 'user.admin']],
                context: new ExecutionContext($humanEntRadmin, 'corr-rupd-subset-deny'),
            ));
        });

        // 4. Super-admin (*) and trusted System CAN update a role to ['*']
        $superUpdate = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-editor', 'permissions' => ['*']],
            context: new ExecutionContext($superAdmin, 'corr-rupd-super-ok'),
        ));
        self::assertTrue($superUpdate->data['updated']);

        $directUpdate = new RoleUpdateOperation($roles, $users);
        $sysUpdate = $directUpdate->execute(
            ['role_id' => 'role-editor', 'permissions' => ['*', 'audit.read']],
            new ExecutionContext(new AuthenticatedActor('system', ActorType::System), 'corr-rupd-sys-ok'),
        );
        self::assertTrue($sysUpdate->data['updated']);
    }

    public function testRoleUpdateEnforcesCallerDominanceAndLastActiveWildcardLockout(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-11T10:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $now = $clock->now();

        // Separate active roles already hold role.admin and user.admin, plus one active '*' super-admin role.
        $roles->save(new Role('role-super', 'super', 'Super Admin', ['*']));
        $roles->save(new Role('role-super-inactive', 'super_inactive', 'Inactive Super', ['*']));
        $roles->save(new Role('role-radmin', 'radmin', 'Role Admin', ['role.admin']));
        $roles->save(new Role('role-uadmin', 'uadmin', 'User Admin', ['user.admin']));
        $roles->save(new Role('role-entity-broad', 'entity_broad', 'Entity Broad', ['entity.*']));
        $roles->save(new Role('role-content-editor', 'content_editor', 'Content Editor', ['entity.content.article.read']));

        $users->save(new User('usr-super', 'super', 'super@example.com', true, ['role-super'], $now, $now));
        $users->save(new User('usr-super-inactive', 'super_inact', 'si@example.com', false, ['role-super-inactive'], $now, $now));
        $users->save(new User('usr-radmin', 'radmin', 'ra@example.com', true, ['role-radmin'], $now, $now));
        $users->save(new User('usr-uadmin', 'uadmin', 'ua@example.com', true, ['role-uadmin'], $now, $now));

        $humanRadmin = new AuthenticatedActor('usr-radmin', ActorType::Human, roleIds: ['role-radmin']);
        $agentRadmin = new AuthenticatedActor('tok-radmin', ActorType::Agent, scopes: ['role.admin']);
        $scopedRadmin = new AuthenticatedActor('tok-scoped', ActorType::Agent, scopes: ['role.admin', 'entity.content.*']);
        $superAdmin = new AuthenticatedActor('usr-super', ActorType::Human, roleIds: ['role-super']);
        $systemActor = new AuthenticatedActor('system', ActorType::System);
        $directUpdate = new RoleUpdateOperation($roles, $users);

        // 1. Non-wildcard role.admin actors (human and agent) CANNOT downgrade or rename a '*' role (live or dry-run).
        foreach ([$humanRadmin, $agentRadmin] as $actor) {
            foreach ([['permissions' => []], ['permissions' => ['role.admin']], ['label' => 'Hijacked']] as $patch) {
                foreach ([false, true] as $dryRun) {
                    $this->assertThrows(AuthorizationException::class, static function () use ($bus, $actor, $patch, $dryRun): void {
                        $bus->execute(new OperationRequest(
                            operation: 'role.update',
                            input: ['role_id' => 'role-super', ...$patch],
                            context: new ExecutionContext($actor, 'corr-dom-deny-super', dryRun: $dryRun),
                        ));
                    });
                }
            }
        }
        self::assertSame(['*'], $roles->findById('role-super')?->permissions);
        self::assertSame('Super Admin', $roles->findById('role-super')?->label);

        // 2. Scoped role.admin + entity.content.* actor CANNOT downgrade broader entity.* role,
        //    but CAN downgrade a strictly dominated role (entity.content.article.read -> []).
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $scopedRadmin): void {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-entity-broad', 'permissions' => []],
                context: new ExecutionContext($scopedRadmin, 'corr-dom-deny-broad'),
            ));
        });

        $dominatedUpdate = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-content-editor', 'permissions' => []],
            context: new ExecutionContext($scopedRadmin, 'corr-dom-allow-sub'),
        ));
        self::assertTrue($dominatedUpdate->data['updated']);
        self::assertSame([], $roles->findById('role-content-editor')?->permissions);

        // 3. Even '*' super-admin and System CANNOT strip '*' from the last active '*' role
        //    (separate active role.admin/user.admin roles and inactive '*' user do not count).
        foreach ([false, true] as $dryRun) {
            try {
                $bus->execute(new OperationRequest(
                    operation: 'role.update',
                    input: ['role_id' => 'role-super', 'permissions' => ['role.admin', 'user.admin']],
                    context: new ExecutionContext($superAdmin, 'corr-wildcard-lock-super', dryRun: $dryRun),
                ));
                self::fail('Expected UserException when stripping last active "*" role.');
            } catch (UserException $e) {
                self::assertStringContainsString('wildcard "*"', $e->getMessage());
            }

            try {
                $directUpdate->execute(
                    ['role_id' => 'role-super', 'permissions' => []],
                    new ExecutionContext($systemActor, 'corr-wildcard-lock-sys', dryRun: $dryRun),
                );
                self::fail('Expected UserException when System strips last active "*" role.');
            } catch (UserException $e) {
                self::assertStringContainsString('wildcard "*"', $e->getMessage());
            }
        }
        self::assertSame(['*'], $roles->findById('role-super')?->permissions);

        // 4. Once another active user holds a '*' role, '*' and System CAN downgrade role-super,
        //    while non-wildcard role.admin STILL cannot due to caller dominance.
        $users->save(new User('usr-super-inactive', 'super_inact', 'si@example.com', true, ['role-super-inactive'], $now, $now));

        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $humanRadmin): void {
            $bus->execute(new OperationRequest(
                operation: 'role.update',
                input: ['role_id' => 'role-super', 'permissions' => []],
                context: new ExecutionContext($humanRadmin, 'corr-dom-still-deny'),
            ));
        });

        $superDowngrade = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-super', 'permissions' => ['role.admin']],
            context: new ExecutionContext($superAdmin, 'corr-super-downgrade-ok'),
        ));
        self::assertTrue($superDowngrade->data['updated']);
        self::assertSame(['role.admin'], $roles->findById('role-super')?->permissions);

        // System bypasses dominance to restore '*' on role-super and then downgrade role-super-inactive
        $sysRestore = $directUpdate->execute(
            ['role_id' => 'role-super', 'permissions' => ['*']],
            new ExecutionContext($systemActor, 'corr-sys-restore-ok'),
        );
        self::assertTrue($sysRestore->data['updated']);

        $sysDowngrade = $directUpdate->execute(
            ['role_id' => 'role-super-inactive', 'permissions' => []],
            new ExecutionContext($systemActor, 'corr-sys-downgrade-ok'),
        );
        self::assertTrue($sysDowngrade->data['updated']);
        self::assertSame([], $roles->findById('role-super-inactive')?->permissions);
    }

    public function testAnonymousRoleCannotBeDeletedButCanBeUpdated(): void
    {
        $clock = new FixedClock(new DateTimeImmutable('2026-12-14T08:00:00+00:00', new DateTimeZone('UTC')));
        $kernel = $this->bootKernelWithClock(new InMemoryConnection(), $clock);
        $container = $kernel->container();

        $bus = $this->getService($container, OperationBus::class);
        $roles = $this->getService($container, RoleRepositoryInterface::class);
        $users = $this->getService($container, UserRepositoryInterface::class);
        $now = $clock->now();

        $roles->save(new Role('role-admin', 'admin', 'Admin', ['*']));
        $roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published'],
        ));
        $users->save(new User('usr-admin', 'admin', 'admin@example.com', true, ['role-admin'], $now, $now));

        $adminActor = new AuthenticatedActor('usr-admin', ActorType::Human, roleIds: ['role-admin']);
        $readerActor = new AuthenticatedActor('tok-read', ActorType::Agent, scopes: ['role.read']);
        $systemActor = new AuthenticatedActor('system', ActorType::System);
        $directDelete = new RoleDeleteOperation($roles, $users);

        // 1. Unauthorized actor still receives AuthorizationException before operation validation
        $this->assertThrows(AuthorizationException::class, static function () use ($bus, $readerActor): void {
            $bus->execute(new OperationRequest(
                operation: 'role.delete',
                input: ['role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID],
                context: new ExecutionContext($readerActor, 'corr-anon-del-unauth'),
            ));
        });

        // 2. Authorized admin (via OperationBus) and trusted System (direct) cannot delete role_anonymous on live or dry-run
        foreach ([false, true] as $dryRun) {
            try {
                $bus->execute(new OperationRequest(
                    operation: 'role.delete',
                    input: ['role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID],
                    context: new ExecutionContext($adminActor, 'corr-anon-del-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                ));
                self::fail('Expected ValidationException when deleting role_anonymous.');
            } catch (ValidationException $e) {
                $errors = $e->validationResult()->errors;
                self::assertCount(1, $errors);
                self::assertSame('/role_id', $errors[0]->path);
                self::assertSame('protected', $errors[0]->keyword);
                self::assertStringContainsString(AuthenticatedActor::ANONYMOUS_ROLE_ID, $errors[0]->message);
                self::assertStringContainsString('protected', $errors[0]->message);
                self::assertStringContainsString('[]', $errors[0]->message);
            }

            try {
                $directDelete->execute(
                    ['role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID],
                    new ExecutionContext($systemActor, 'corr-anon-del-sys-' . ($dryRun ? 'dry' : 'live'), dryRun: $dryRun),
                );
                self::fail('Expected ValidationException when System deletes role_anonymous.');
            } catch (ValidationException $e) {
                self::assertArrayHasKey('/role_id', $e->validationResult()->errorsByPath());
            }
        }

        $stillExists = $roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);
        self::assertNotNull($stillExists);
        self::assertSame(['entity.content.article.read_published'], $stillExists->permissions);

        // 3. role.update on role_anonymous (including clearing permissions to []) continues to succeed (dry-run & live)
        $dryClear = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID, 'permissions' => []],
            context: new ExecutionContext($adminActor, 'corr-anon-upd-clear-dry', dryRun: true),
        ));
        self::assertTrue($dryClear->dryRun);
        self::assertFalse($dryClear->data['updated']);
        self::assertSame(['entity.content.article.read_published'], $roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID)?->permissions);

        $liveClear = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID, 'permissions' => []],
            context: new ExecutionContext($adminActor, 'corr-anon-upd-clear-live'),
        ));
        self::assertFalse($liveClear->dryRun);
        self::assertTrue($liveClear->data['updated']);
        self::assertSame([], $roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID)?->permissions);

        $liveGrant = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: [
                'role_id' => AuthenticatedActor::ANONYMOUS_ROLE_ID,
                'label' => 'Anonymous Visitors',
                'permissions' => ['entity.content.article.read_published'],
            ],
            context: new ExecutionContext($adminActor, 'corr-anon-upd-grant-live'),
        ));
        self::assertTrue($liveGrant->data['updated']);
        $updated = $roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);
        self::assertNotNull($updated);
        self::assertSame('Anonymous Visitors', $updated->label);
        self::assertSame(['entity.content.article.read_published'], $updated->permissions);
    }

    private function bootKernelWithClock(ConnectionInterface $connection, FixedClock $clock): Kernel
    {
        $clockModule = new class ($clock) implements ModuleInterface {
            public function __construct(private readonly FixedClock $clock) {}

            public function name(): string
            {
                return 'test.clock';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(ClockInterface::class, fn(): ClockInterface => $this->clock);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            $clockModule,
            new DatabaseModule($connection),
            new UserModule(),
        ]);
        $kernel->boot();

        return $kernel;
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T
     */
    private function getService(ContainerInterface $container, string $type): object
    {
        $service = $container->get($type);
        self::assertInstanceOf($type, $service);

        return $service;
    }

    /**
     * @param class-string<Throwable> $exceptionClass
     * @param callable(): void $callback
     */
    private function assertThrows(string $exceptionClass, callable $callback): void
    {
        try {
            $callback();
            self::fail(sprintf('Expected %s to be thrown.', $exceptionClass));
        } catch (Throwable $e) {
            self::assertInstanceOf($exceptionClass, $e);
        }
    }
}
