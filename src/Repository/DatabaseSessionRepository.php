<?php

declare(strict_types=1);

namespace PhrameCms\User\Repository;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Schema\UserSchemaInstaller;
use SensitiveParameter;

final readonly class DatabaseSessionRepository implements SessionRepositoryInterface
{
    public function __construct(
        private ConnectionInterface $connection,
    ) {}

    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?UserSession
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('token_hash', '=', $tokenHash)
            ->first();

        return $row === null ? null : $this->hydrateSession($row);
    }

    public function findById(string $id): ?UserSession
    {
        $row = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('id', '=', $id)
            ->first();

        return $row === null ? null : $this->hydrateSession($row);
    }

    /**
     * @throws UserException
     */
    public function save(UserSession $session, #[SensitiveParameter] string $tokenHash): void
    {
        if ($tokenHash === '') {
            throw new UserException('Session tokenHash cannot be empty.');
        }

        $existing = $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->select('id')
            ->where('id', '=', $session->id)
            ->first();

        $payload = [
            'user_id' => $session->userId,
            'token_hash' => $tokenHash,
            'csrf_token' => $session->csrfToken,
            'expires_at' => self::formatDateTime($session->expiresAt),
            'revoked_at' => self::formatNullableDateTime($session->revokedAt),
            'last_seen_at' => self::formatNullableDateTime($session->lastSeenAt),
            'created_at' => self::formatDateTime($session->createdAt),
        ];

        try {
            if ($existing === null) {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_SESSIONS)
                    ->insert(['id' => $session->id, ...$payload]);
            } else {
                $this->connection->query()
                    ->table(UserSchemaInstaller::TABLE_SESSIONS)
                    ->where('id', '=', $session->id)
                    ->update($payload);
            }
        } catch (UniqueConstraintViolationException $e) {
            throw new UserException(
                sprintf('Session "%s" violates a unique constraint.', $session->id),
                0,
                $e,
            );
        }
    }

    public function revoke(string $sessionId, DateTimeImmutable $revokedAt): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('id', '=', $sessionId)
            ->andWhere('revoked_at', 'IS NULL')
            ->update([
                'revoked_at' => self::formatDateTime($revokedAt),
            ]);
    }

    public function revokeAllForUser(string $userId, DateTimeImmutable $revokedAt): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('user_id', '=', $userId)
            ->andWhere('revoked_at', 'IS NULL')
            ->update([
                'revoked_at' => self::formatDateTime($revokedAt),
            ]);
    }

    public function touchLastSeen(string $sessionId, DateTimeImmutable $seenAt): void
    {
        $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('id', '=', $sessionId)
            ->update([
                'last_seen_at' => self::formatDateTime($seenAt),
            ]);
    }

    public function purgeExpired(DateTimeImmutable $now): int
    {
        return $this->connection->query()
            ->table(UserSchemaInstaller::TABLE_SESSIONS)
            ->where('expires_at', '<=', self::formatDateTime($now))
            ->delete();
    }

    /**
     * @param array<string, mixed> $row
     * @throws UserException
     */
    private function hydrateSession(array $row): UserSession
    {
        return new UserSession(
            id: self::requireString($row, 'id'),
            userId: self::requireString($row, 'user_id'),
            csrfToken: self::requireString($row, 'csrf_token'),
            expiresAt: self::parseDateTime(self::requireString($row, 'expires_at')),
            revokedAt: self::parseNullableDateTime(self::optionalString($row, 'revoked_at')),
            lastSeenAt: self::parseNullableDateTime(self::optionalString($row, 'last_seen_at')),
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
