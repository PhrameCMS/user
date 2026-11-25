<?php

declare(strict_types=1);

namespace PhrameCms\User\Repository;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Schema\UserSchemaInstaller;
use SensitiveParameter;

final readonly class DatabaseOneTimeLoginTokenRepository implements OneTimeLoginTokenRepositoryInterface
{
    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    /**
     * @throws UserException
     */
    public function save(OneTimeLoginToken $token, #[SensitiveParameter] string $tokenHash): void
    {
        if ($tokenHash === '') {
            throw new UserException('One-time login tokenHash cannot be empty.');
        }

        $existing = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->select('id')
            ->where('id', '=', $token->id)
            ->first();

        $payload = [
            'user_id' => $token->userId,
            'token_hash' => $tokenHash,
            'purpose' => $token->purpose->value,
            'redirect_path' => $token->redirectPath,
            'expires_at' => self::formatDateTime($token->expiresAt),
            'consumed_at' => self::formatNullableDateTime($token->consumedAt),
            'created_at' => self::formatDateTime($token->createdAt),
        ];

        try {
            if ($existing === null) {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
                    ->insert(['id' => $token->id, ...$payload]);
            } else {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
                    ->where('id', '=', $token->id)
                    ->update($payload);
            }
        } catch (UniqueConstraintViolationException $e) {
            throw new UserException(
                sprintf('One-time login token "%s" violates a unique constraint.', $token->id),
                0,
                $e,
            );
        }
    }

    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?OneTimeLoginToken
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('token_hash', '=', $tokenHash)
            ->first();

        return $row === null ? null : $this->hydrateToken($row);
    }

    public function consumeIfUnused(string $id, DateTimeImmutable $consumedAt): bool
    {
        $affected = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('id', '=', $id)
            ->andWhere('consumed_at', 'IS NULL')
            ->update([
                'consumed_at' => self::formatDateTime($consumedAt),
            ]);

        return $affected === 1;
    }

    public function revokeAllForUser(
        string $userId,
        DateTimeImmutable $revokedAt,
        ?OneTimeLoginPurpose $purpose = null,
    ): void {
        $query = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('user_id', '=', $userId)
            ->andWhere('consumed_at', 'IS NULL');

        if ($purpose !== null) {
            $query = $query->andWhere('purpose', '=', $purpose->value);
        }

        $query->update([
            'consumed_at' => self::formatDateTime($revokedAt),
        ]);
    }

    public function purgeExpired(DateTimeImmutable $now): int
    {
        return $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_ONE_TIME_TOKENS)
            ->where('expires_at', '<=', self::formatDateTime($now))
            ->delete();
    }

    /**
     * @param array<string, mixed> $row
     *
     * @throws UserException
     */
    private function hydrateToken(array $row): OneTimeLoginToken
    {
        $purposeValue = self::requireString($row, 'purpose');
        $purpose = OneTimeLoginPurpose::tryFrom($purposeValue);
        if ($purpose === null) {
            throw new UserException(sprintf('Unknown one-time login token purpose "%s".', $purposeValue));
        }

        return new OneTimeLoginToken(
            id: self::requireString($row, 'id'),
            userId: self::requireString($row, 'user_id'),
            purpose: $purpose,
            expiresAt: self::parseDateTime(self::requireString($row, 'expires_at')),
            consumedAt: self::parseNullableDateTime(self::optionalString($row, 'consumed_at')),
            createdAt: self::parseDateTime(self::requireString($row, 'created_at')),
            redirectPath: self::optionalString($row, 'redirect_path'),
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
     *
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
     *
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
