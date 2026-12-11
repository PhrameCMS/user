<?php

declare(strict_types=1);

namespace PhrameCms\User\Schema;

use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Contract\SchemaBuilderInterface;
use PhrameCms\Database\Contract\SchemaInstallerInterface;
use PhrameCms\Database\Exception\SchemaException;
use PhrameCms\Database\Schema\ColumnType;
use PhrameCms\Database\Schema\TableBlueprint;
use PhrameCms\User\UserModule;

final class UserSchemaInstaller implements SchemaInstallerInterface
{
    public const string TABLE_USERS = 'phrame_users';
    public const string TABLE_ROLES = 'phrame_roles';
    public const string TABLE_USER_ROLES = 'phrame_user_roles';
    public const string TABLE_AGENT_TOKENS = 'phrame_agent_tokens';
    public const string TABLE_AUDIT_LOG = 'phrame_audit_log';
    public const string TABLE_SESSIONS = 'phrame_sessions';
    public const string TABLE_ONE_TIME_TOKENS = 'phrame_user_one_time_tokens';

    private readonly SchemaBuilderInterface $schema;

    public function __construct(
        ConnectionInterface $connection,
        ?SchemaBuilderInterface $schema = null,
    ) {
        $this->schema = $schema ?? $connection->schema();
    }

    public function name(): string
    {
        return UserModule::NAME;
    }

    /**
     * @return list<string>
     */
    public function tables(): array
    {
        return [
            self::TABLE_USERS,
            self::TABLE_ROLES,
            self::TABLE_USER_ROLES,
            self::TABLE_AGENT_TOKENS,
            self::TABLE_AUDIT_LOG,
            self::TABLE_SESSIONS,
            self::TABLE_ONE_TIME_TOKENS,
        ];
    }

    /**
     * @throws SchemaException
     */
    public function isInstalled(): bool
    {
        foreach ($this->tables() as $table) {
            if (!$this->schema->hasTable($table)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Idempotently installs all user, role, agent token, session, one-time login token (`phrame_user_one_time_tokens`), and audit log tables.
     *
     * @throws SchemaException
     */
    public function install(): void
    {
        if (!$this->schema->hasTable(self::TABLE_USERS)) {
            $this->schema->createTable(self::TABLE_USERS, static function (TableBlueprint $table): void {
                $table->column('id', ColumnType::String, length: 64);
                $table->column('username', ColumnType::String, length: 191);
                $table->column('email', ColumnType::String, length: 191);
                $table->column('password_hash', ColumnType::String, nullable: true, length: 255);
                $table->column('active', ColumnType::Boolean, default: true);
                $table->column('created_at', ColumnType::DateTime);
                $table->column('updated_at', ColumnType::DateTime);
                $table->primaryKey('id');
                $table->uniqueIndex(['username'], 'uniq_phrame_users_username');
                $table->uniqueIndex(['email'], 'uniq_phrame_users_email');
            });
        }

        if (!$this->schema->hasTable(self::TABLE_ROLES)) {
            $this->schema->createTable(self::TABLE_ROLES, static function (TableBlueprint $table): void {
                $table->column('id', ColumnType::String, length: 64);
                $table->column('name', ColumnType::String, length: 191);
                $table->column('label', ColumnType::String, length: 191);
                $table->column('permissions', ColumnType::Json);
                $table->primaryKey('id');
                $table->uniqueIndex(['name'], 'uniq_phrame_roles_name');
            });
        }

        if (!$this->schema->hasTable(self::TABLE_USER_ROLES)) {
            $this->schema->createTable(self::TABLE_USER_ROLES, static function (TableBlueprint $table): void {
                $table->column('user_id', ColumnType::String, length: 64);
                $table->column('role_id', ColumnType::String, length: 64);
                $table->primaryKey('user_id', 'role_id');
                $table->index(['role_id'], 'idx_phrame_user_roles_role');
                $table->foreignKey(
                    ['user_id'],
                    self::TABLE_USERS,
                    ['id'],
                    'fk_phrame_user_roles_user',
                    'CASCADE',
                    'CASCADE',
                );
                $table->foreignKey(
                    ['role_id'],
                    self::TABLE_ROLES,
                    ['id'],
                    'fk_phrame_user_roles_role',
                    'CASCADE',
                    'CASCADE',
                );
            });
        }

        if (!$this->schema->hasTable(self::TABLE_AGENT_TOKENS)) {
            $this->schema->createTable(self::TABLE_AGENT_TOKENS, static function (TableBlueprint $table): void {
                $table->column('id', ColumnType::String, length: 64);
                $table->column('name', ColumnType::String, length: 191);
                $table->column('token_prefix', ColumnType::String, length: 32);
                $table->column('token_hash', ColumnType::String, length: 64);
                $table->column('scopes', ColumnType::Json);
                $table->column('on_behalf_of', ColumnType::String, nullable: true, length: 64);
                $table->column('expires_at', ColumnType::DateTime, nullable: true);
                $table->column('revoked_at', ColumnType::DateTime, nullable: true);
                $table->column('last_used_at', ColumnType::DateTime, nullable: true);
                $table->column('created_at', ColumnType::DateTime);
                $table->primaryKey('id');
                $table->uniqueIndex(['token_hash'], 'uniq_phrame_agent_tokens_hash');
                $table->index(['on_behalf_of'], 'idx_phrame_agent_tokens_on_behalf_of');
            });
        }

        if (!$this->schema->hasTable(self::TABLE_AUDIT_LOG)) {
            $this->schema->createTable(self::TABLE_AUDIT_LOG, static function (TableBlueprint $table): void {
                $table->column('seq', ColumnType::Integer, autoIncrement: true);
                $table->column('id', ColumnType::String, length: 64);
                $table->column('occurred_at', ColumnType::DateTime);
                $table->column('actor_id', ColumnType::String, length: 191);
                $table->column('actor_type', ColumnType::String, length: 32);
                $table->column('on_behalf_of', ColumnType::String, nullable: true, length: 191);
                $table->column('session_id', ColumnType::String, nullable: true, length: 191);
                $table->column('operation', ColumnType::String, length: 191);
                $table->column('target', ColumnType::String, nullable: true, length: 191);
                $table->column('dry_run', ColumnType::Boolean);
                $table->column('success', ColumnType::Boolean);
                $table->column('before_hash', ColumnType::String, nullable: true, length: 128);
                $table->column('after_hash', ColumnType::String, nullable: true, length: 128);
                $table->column('correlation_id', ColumnType::String, nullable: true, length: 191);
                $table->column('metadata', ColumnType::Json);
                $table->primaryKey('seq');
                $table->uniqueIndex(['id'], 'uniq_phrame_audit_log_id');
                $table->index(['occurred_at'], 'idx_phrame_audit_log_occurred_at');
                $table->index(['actor_id'], 'idx_phrame_audit_log_actor_id');
                $table->index(['actor_type'], 'idx_phrame_audit_log_actor_type');
                $table->index(['operation'], 'idx_phrame_audit_log_operation');
                $table->index(['correlation_id'], 'idx_phrame_audit_log_correlation_id');
            });
        }

        if (!$this->schema->hasTable(self::TABLE_SESSIONS)) {
            $this->schema->createTable(self::TABLE_SESSIONS, static function (TableBlueprint $table): void {
                $table->column('id', ColumnType::String, length: 64);
                $table->column('user_id', ColumnType::String, length: 64);
                $table->column('token_hash', ColumnType::String, length: 64);
                $table->column('csrf_token', ColumnType::String, length: 64);
                $table->column('expires_at', ColumnType::DateTime);
                $table->column('revoked_at', ColumnType::DateTime, nullable: true);
                $table->column('last_seen_at', ColumnType::DateTime, nullable: true);
                $table->column('created_at', ColumnType::DateTime);
                $table->primaryKey('id');
                $table->uniqueIndex(['token_hash'], 'uniq_phrame_sessions_token_hash');
                $table->index(['user_id'], 'idx_phrame_sessions_user_id');
                $table->index(['expires_at'], 'idx_phrame_sessions_expires_at');
                $table->foreignKey(
                    ['user_id'],
                    self::TABLE_USERS,
                    ['id'],
                    'fk_phrame_sessions_user',
                    'CASCADE',
                    'CASCADE',
                );
            });
        }

        if (!$this->schema->hasTable(self::TABLE_ONE_TIME_TOKENS)) {
            $this->schema->createTable(self::TABLE_ONE_TIME_TOKENS, static function (TableBlueprint $table): void {
                $table->column('id', ColumnType::String, length: 64);
                $table->column('user_id', ColumnType::String, length: 64);
                $table->column('token_hash', ColumnType::String, length: 64);
                $table->column('purpose', ColumnType::String, length: 32);
                $table->column('redirect_path', ColumnType::String, nullable: true, length: 255);
                $table->column('expires_at', ColumnType::DateTime);
                $table->column('consumed_at', ColumnType::DateTime, nullable: true);
                $table->column('created_at', ColumnType::DateTime);
                $table->primaryKey('id');
                $table->uniqueIndex(['token_hash'], 'uniq_phrame_user_one_time_tokens_hash');
                $table->index(['user_id'], 'idx_phrame_user_one_time_tokens_user_id');
                $table->index(['expires_at'], 'idx_phrame_user_one_time_tokens_expires_at');
                $table->foreignKey(
                    ['user_id'],
                    self::TABLE_USERS,
                    ['id'],
                    'fk_phrame_user_one_time_tokens_user',
                    'CASCADE',
                    'CASCADE',
                );
            });
        }
    }
}
