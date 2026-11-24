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
     *     userId: string,
     *     expiresAt: string,
     *     revokedAt: string|null,
     *     lastSeenAt: string|null,
     *     createdAt: string,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'userId' => $this->userId,
            'expiresAt' => $this->expiresAt->format(DateTimeInterface::ATOM),
            'revokedAt' => $this->revokedAt?->format(DateTimeInterface::ATOM),
            'lastSeenAt' => $this->lastSeenAt?->format(DateTimeInterface::ATOM),
            'createdAt' => $this->createdAt->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     userId: string,
     *     expiresAt: string,
     *     revokedAt: string|null,
     *     lastSeenAt: string|null,
     *     createdAt: string,
     * }
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * @return array{
     *     id: string,
     *     userId: string,
     *     expiresAt: string,
     *     revokedAt: string|null,
     *     lastSeenAt: string|null,
     *     createdAt: string,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
