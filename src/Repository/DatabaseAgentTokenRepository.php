<?php

declare(strict_types=1);

namespace PhrameCms\User\Repository;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Schema\UserSchemaInstaller;
use SensitiveParameter;

final readonly class DatabaseAgentTokenRepository implements AgentTokenRepositoryInterface
{
    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?AgentToken
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->where('token_hash', '=', $tokenHash)
            ->first();

        return $row === null ? null : $this->hydrateToken($row);
    }

    public function findById(string $id): ?AgentToken
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->where('id', '=', $id)
            ->first();

        return $row === null ? null : $this->hydrateToken($row);
    }

    /**
     * @throws ResourceConflictException|UserException
     */
    public function save(AgentToken $token): void
    {
        $existing = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->select('id')
            ->where('id', '=', $token->id)
            ->first();

        $tokenHash = $token->tokenHash();

        if ($existing === null && ($tokenHash === null || $tokenHash === '')) {
            throw new UserException('AgentToken tokenHash is required when creating a new token.');
        }

        $payload = [
            'name' => $token->name,
            'token_prefix' => $token->tokenPrefix,
            'scopes' => json_encode(array_values($token->scopes), JSON_THROW_ON_ERROR),
            'on_behalf_of' => $token->onBehalfOf,
            'expires_at' => self::formatNullableDateTime($token->expiresAt),
            'revoked_at' => self::formatNullableDateTime($token->revokedAt),
            'last_used_at' => self::formatNullableDateTime($token->lastUsedAt),
            'created_at' => self::formatDateTime($token->createdAt),
        ];

        if ($tokenHash !== null && $tokenHash !== '') {
            $payload['token_hash'] = $tokenHash;
        }

        try {
            if ($existing === null) {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
                    ->insert(['id' => $token->id, ...$payload]);
            } else {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
                    ->where('id', '=', $token->id)
                    ->update($payload);
            }
        } catch (UniqueConstraintViolationException $e) {
            throw new ResourceConflictException(
                sprintf('Agent token "%s" violates a unique constraint.', $token->id),
                0,
                $e,
            );
        }
    }

    public function revoke(string $id, DateTimeImmutable $revokedAt): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->where('id', '=', $id)
            ->update([
                'revoked_at' => self::formatDateTime($revokedAt),
            ]);
    }

    public function touchLastUsed(string $id, DateTimeImmutable $lastUsedAt): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->where('id', '=', $id)
            ->update([
                'last_used_at' => self::formatDateTime($lastUsedAt),
            ]);
    }

    /**
     * @return list<AgentToken>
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
            ->table(UserSchemaInstaller::TABLE_AGENT_TOKENS)
            ->orderBy('created_at', 'ASC')
            ->orderBy('id', 'ASC')
            ->limit($limit)
            ->offset($offset)
            ->get();

        $tokens = [];
        foreach ($rows as $row) {
            $tokens[] = $this->hydrateToken($row);
        }

        return $tokens;
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private function hydrateToken(array $row): AgentToken
    {
        $rawScopes = self::requireString($row, 'scopes');
        $decoded = json_decode($rawScopes, true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($decoded)) {
            throw new UserException('AgentToken scopes column must decode to a JSON array.');
        }

        $scopes = [];
        foreach ($decoded as $scope) {
            if (!is_string($scope)) {
                throw new UserException('AgentToken scopes entries must be strings.');
            }

            $scopes[] = $scope;
        }

        return new AgentToken(
            id: self::requireString($row, 'id'),
            name: self::requireString($row, 'name'),
            tokenPrefix: self::requireString($row, 'token_prefix'),
            scopes: $scopes,
            onBehalfOf: self::optionalString($row, 'on_behalf_of'),
            expiresAt: self::parseNullableDateTime(self::optionalString($row, 'expires_at')),
            revokedAt: self::parseNullableDateTime(self::optionalString($row, 'revoked_at')),
            lastUsedAt: self::parseNullableDateTime(self::optionalString($row, 'last_used_at')),
            createdAt: self::parseDateTime(self::requireString($row, 'created_at')),
            tokenHash: self::requireString($row, 'token_hash'),
        );
    }

    private static function formatDateTime(DateTimeImmutable $value): string
    {
        return $value->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private static function formatNullableDateTime(?DateTimeImmutable $value): ?string
    {
        return $value === null ? null : self::formatDateTime($value);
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

    private static function parseNullableDateTime(?string $value): ?DateTimeImmutable
    {
        return $value === null ? null : self::parseDateTime($value);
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
}
