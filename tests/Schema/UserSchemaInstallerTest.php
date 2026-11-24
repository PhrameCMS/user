<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Schema;

use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PHPUnit\Framework\TestCase;

final class UserSchemaInstallerTest extends TestCase
{
    public function testInstallsAllExpectedTablesIdempotently(): void
    {
        $connection = new InMemoryConnection();
        $installer = new UserSchemaInstaller($connection);

        $schema = $connection->schema();
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_USERS));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_ROLES));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_USER_ROLES));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_AGENT_TOKENS));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_AUDIT_LOG));
        self::assertFalse($schema->hasTable(UserSchemaInstaller::TABLE_SESSIONS));

        $installer->install();
        // Calling install() a second time must be idempotent.
        $installer->install();

        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_USERS));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_ROLES));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_USER_ROLES));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_AGENT_TOKENS));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_AUDIT_LOG));
        self::assertTrue($schema->hasTable(UserSchemaInstaller::TABLE_SESSIONS));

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
    }
}
