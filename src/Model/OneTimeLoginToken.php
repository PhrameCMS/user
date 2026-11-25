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
     *     userId: string,
     *     purpose: string,
     *     expiresAt: string,
     *     consumedAt: string|null,
     *     createdAt: string,
     *     redirectPath: string|null,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'userId' => $this->userId,
            'purpose' => $this->purpose->value,
            'expiresAt' => $this->expiresAt->format(DateTimeInterface::ATOM),
            'consumedAt' => $this->consumedAt?->format(DateTimeInterface::ATOM),
            'createdAt' => $this->createdAt->format(DateTimeInterface::ATOM),
            'redirectPath' => $this->redirectPath,
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     userId: string,
     *     purpose: string,
     *     expiresAt: string,
     *     consumedAt: string|null,
     *     createdAt: string,
     *     redirectPath: string|null,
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
     *     purpose: string,
     *     expiresAt: string,
     *     consumedAt: string|null,
     *     createdAt: string,
     *     redirectPath: string|null,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
