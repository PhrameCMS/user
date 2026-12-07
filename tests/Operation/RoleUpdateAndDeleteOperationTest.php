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
        $admin = new AuthenticatedActor('tok-role-admin', ActorType::Agent, scopes: ['role.admin']);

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

        // 5. Adding an active user with role-role-admin lets role-admin drop wildcard without lockout
        $users->save(new User('usr-radmin-active', 'radmin_active', 'ra@example.com', true, ['role-role-admin'], $now, $now));
        $downgraded = $bus->execute(new OperationRequest(
            operation: 'role.update',
            input: ['role_id' => 'role-admin', 'permissions' => ['entity.read']],
            context: new ExecutionContext($adminActor, 'corr-downgrade-ok'),
        ));
        self::assertTrue($downgraded->data['updated']);
        self::assertSame(['entity.read'], $roles->findById('role-admin')?->permissions);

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
