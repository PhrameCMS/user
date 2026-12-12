<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Schema;

use PhrameCms\Database\Contract\SchemaInstallerInterface;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\Database\Schema\SchemaInstallRunner;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;

final class UserSchemaInstallerTest extends TestCase
{
    public function testInstallsAllExpectedTablesIdempotently(): void
    {
        $connection = new InMemoryConnection();
        $installer = new UserSchemaInstaller($connection);

        $expectedTables = [
            UserSchemaInstaller::TABLE_USERS,
            UserSchemaInstaller::TABLE_ROLES,
            UserSchemaInstaller::TABLE_USER_ROLES,
            UserSchemaInstaller::TABLE_AGENT_TOKENS,
            UserSchemaInstaller::TABLE_AUDIT_LOG,
            UserSchemaInstaller::TABLE_SESSIONS,
            UserSchemaInstaller::TABLE_ONE_TIME_TOKENS,
        ];

        self::assertInstanceOf(SchemaInstallerInterface::class, $installer);
        self::assertSame(UserModule::NAME, $installer->name());
        self::assertSame($expectedTables, $installer->tables());

        $schema = $connection->schema();
        self::assertFalse($installer->isInstalled());
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_USERS));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_ROLES));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_USER_ROLES));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_AGENT_TOKENS));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_AUDIT_LOG));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_SESSIONS));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS));

        $installer->install();
        self::assertTrue($installer->isInstalled());

        // Calling install() a second time must be idempotent.
        $installer->install();
        self::assertTrue($installer->isInstalled());

        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_USERS));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_ROLES));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_USER_ROLES));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_AGENT_TOKENS));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_AUDIT_LOG));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_SESSIONS));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS));

        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_USERS, 'password_hash'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_AGENT_TOKENS, 'token_hash'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_AGENT_TOKENS, 'token_prefix'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_AUDIT_LOG, 'seq'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_AUDIT_LOG, 'metadata'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'id'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'user_id'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'token_hash'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'csrf_token'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'expires_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'revoked_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'last_seen_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_SESSIONS, 'created_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'id'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'user_id'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'token_hash'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'purpose'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'redirect_path'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'expires_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'consumed_at'));
        self::assertTrue($schema->hasColumn(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS, 'created_at'));

        // Missing any single table causes isInstalled() to return false until repaired by install().
        foreach ($expectedTables as $index => $table) {
            // $expectedTables is in creation order (dependencies first): drop dependents before the target
            // so foreign keys never reference a missing table.
            foreach (array_reverse(array_slice($expectedTables, $index + 1)) as $dependent) {
                $schema->dropTableIfExists($dependent);
            }

            $schema->dropTableIfExists($table);
            self::assertFalse($installer->isInstalled(), sprintf('Expected isInstalled() to be false when "%s" is missing.', $table));
            $installer->install();
            self::assertTrue($installer->isInstalled(), sprintf('Expected isInstalled() to be true after recreating "%s".', $table));
        }

        // Users table must enforce unique index on email at the storage layer.
        $connection->query()->table(UserSchemaInstaller::TABLE_USERS)->insert([
            'id' => 'usr-uniq-1',
            'username' => 'u1',
            'email' => 'admin@example.com',
            'password_hash' => null,
            'active' => true,
            'created_at' => '2026-12-08 00:00:00',
            'updated_at' => '2026-12-08 00:00:00',
        ]);
        $duplicateEmailBlocked = false;
        try {
            $connection->query()->table(UserSchemaInstaller::TABLE_USERS)->insert([
                'id' => 'usr-uniq-2',
                'username' => 'u2',
                'email' => 'admin@example.com',
                'password_hash' => null,
                'active' => true,
                'created_at' => '2026-12-08 00:00:00',
                'updated_at' => '2026-12-08 00:00:00',
            ]);
        } catch (UniqueConstraintViolationException) {
            $duplicateEmailBlocked = true;
        }
        self::assertTrue($duplicateEmailBlocked, 'Expected uniq_phrame_users_email unique index to reject duplicate emails.');
    }

    public function testIdempotentExecutionViaSchemaInstallRunner(): void
    {
        $connection = new InMemoryConnection();
        $installer = new UserSchemaInstaller($connection);
        $runner = new SchemaInstallRunner([$installer]);

        $expectedTables = $installer->tables();

        self::assertSame([
            UserModule::NAME => [
                'name' => UserModule::NAME,
                'installed' => false,
                'tables' => $expectedTables,
            ],
        ], $runner->status());

        $firstReport = $runner->installAll();
        $secondReport = $runner->installAll();

        self::assertSame([UserModule::NAME], $firstReport->installers);
        self::assertSame($expectedTables, $firstReport->tables);
        self::assertSame([UserModule::NAME => $expectedTables], $firstReport->tablesByInstaller);
        self::assertSame($firstReport->toArray(), $secondReport->toArray());

        self::assertSame([
            UserModule::NAME => [
                'name' => UserModule::NAME,
                'installed' => true,
                'tables' => $expectedTables,
            ],
        ], $runner->status());
    }
}
