<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use DateTimeImmutable;
use DateTimeInterface;
use JsonSerializable;
use PhrameCms\Core\Contract\DisplayableInterface;
use SensitiveParameter;

final readonly class AgentToken implements DisplayableInterface, JsonSerializable
{
    /**
     * @param list<string> $scopes
     */
    public function __construct(
        public string $id,
        public string $name,
        public string $tokenPrefix,
        public array $scopes,
        public ?string $onBehalfOf,
        public ?DateTimeImmutable $expiresAt,
        public ?DateTimeImmutable $revokedAt,
        public ?DateTimeImmutable $lastUsedAt,
        public DateTimeImmutable $createdAt,
        #[SensitiveParameter]
        private ?string $tokenHash = null,
    ) {}

    public function displayLabel(): string
    {
        $name = trim($this->name);

        return $name !== '' ? $name : $this->id;
    }

    public function tokenHash(): ?string
    {
        return $this->tokenHash;
    }

    /**
     * @return array{
     *     id: string,
     *     name: string,
     *     tokenPrefix: string,
     *     scopes: list<string>,
     *     onBehalfOf: string|null,
     *     expiresAt: string|null,
     *     revokedAt: string|null,
     *     lastUsedAt: string|null,
     *     createdAt: string,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'tokenPrefix' => $this->tokenPrefix,
            'scopes' => $this->scopes,
            'onBehalfOf' => $this->onBehalfOf,
            'expiresAt' => $this->expiresAt?->format(DateTimeInterface::ATOM),
            'revokedAt' => $this->revokedAt?->format(DateTimeInterface::ATOM),
            'lastUsedAt' => $this->lastUsedAt?->format(DateTimeInterface::ATOM),
            'createdAt' => $this->createdAt->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     name: string,
     *     tokenPrefix: string,
     *     scopes: list<string>,
     *     onBehalfOf: string|null,
     *     expiresAt: string|null,
     *     revokedAt: string|null,
     *     lastUsedAt: string|null,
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
     *     name: string,
     *     tokenPrefix: string,
     *     scopes: list<string>,
     *     onBehalfOf: string|null,
     *     expiresAt: string|null,
     *     revokedAt: string|null,
     *     lastUsedAt: string|null,
     *     createdAt: string,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
