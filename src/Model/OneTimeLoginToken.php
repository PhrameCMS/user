<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use DateTimeImmutable;
use DateTimeInterface;
use JsonSerializable;
use SensitiveParameter;

final readonly class OneTimeLoginToken implements JsonSerializable
{
    public function __construct(
        public string $id,
        public string $userId,
        public OneTimeLoginPurpose $purpose,
        public DateTimeImmutable $expiresAt,
        public ?DateTimeImmutable $consumedAt,
        public DateTimeImmutable $createdAt,
        public ?string $redirectPath = null,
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
     *     purpose: string,
     *     expires_at: string,
     *     consumed_at: string|null,
     *     created_at: string,
     *     redirect_path: string|null,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'user_id' => $this->userId,
            'purpose' => $this->purpose->value,
            'expires_at' => $this->expiresAt->format(DateTimeInterface::ATOM),
            'consumed_at' => $this->consumedAt?->format(DateTimeInterface::ATOM),
            'created_at' => $this->createdAt->format(DateTimeInterface::ATOM),
            'redirect_path' => $this->redirectPath,
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     user_id: string,
     *     purpose: string,
     *     expires_at: string,
     *     consumed_at: string|null,
     *     created_at: string,
     *     redirect_path: string|null,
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
     *     purpose: string,
     *     expires_at: string,
     *     consumed_at: string|null,
     *     created_at: string,
     *     redirect_path: string|null,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
