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
     *     token_prefix: string,
     *     scopes: list<string>,
     *     on_behalf_of: string|null,
     *     expires_at: string|null,
     *     revoked_at: string|null,
     *     last_used_at: string|null,
     *     created_at: string,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'name' => $this->name,
            'token_prefix' => $this->tokenPrefix,
            'scopes' => $this->scopes,
            'on_behalf_of' => $this->onBehalfOf,
            'expires_at' => $this->expiresAt?->format(DateTimeInterface::ATOM),
            'revoked_at' => $this->revokedAt?->format(DateTimeInterface::ATOM),
            'last_used_at' => $this->lastUsedAt?->format(DateTimeInterface::ATOM),
            'created_at' => $this->createdAt->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     name: string,
     *     token_prefix: string,
     *     scopes: list<string>,
     *     on_behalf_of: string|null,
     *     expires_at: string|null,
     *     revoked_at: string|null,
     *     last_used_at: string|null,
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
     *     name: string,
     *     token_prefix: string,
     *     scopes: list<string>,
     *     on_behalf_of: string|null,
     *     expires_at: string|null,
     *     revoked_at: string|null,
     *     last_used_at: string|null,
     *     created_at: string,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
