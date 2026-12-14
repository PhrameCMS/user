<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use DateTimeImmutable;
use DateTimeInterface;
use JsonSerializable;
use SensitiveParameter;

final readonly class UserSession implements JsonSerializable
{
    public function __construct(
        public string $id,
        public string $userId,
        #[SensitiveParameter]
        public string $csrfToken,
        public DateTimeImmutable $expiresAt,
        public ?DateTimeImmutable $revokedAt,
        public ?DateTimeImmutable $lastSeenAt,
        public DateTimeImmutable $createdAt,
        #[SensitiveParameter]
        private ?string $tokenHash = null,
    ) {}

    public function tokenHash(): ?string
    {
        return $this->tokenHash;
    }

    /**
     * @return array{
     *     id: string,
     *     user_id: string,
     *     expires_at: string,
     *     revoked_at: string|null,
     *     last_seen_at: string|null,
     *     created_at: string,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'user_id' => $this->userId,
            'expires_at' => $this->expiresAt->format(DateTimeInterface::ATOM),
            'revoked_at' => $this->revokedAt?->format(DateTimeInterface::ATOM),
            'last_seen_at' => $this->lastSeenAt?->format(DateTimeInterface::ATOM),
            'created_at' => $this->createdAt->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     user_id: string,
     *     expires_at: string,
     *     revoked_at: string|null,
     *     last_seen_at: string|null,
     *     created_at: string,
     * }
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * @return array{
     *     id: string,
     *     user_id: string,
     *     expires_at: string,
     *     revoked_at: string|null,
     *     last_seen_at: string|null,
     *     created_at: string,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
