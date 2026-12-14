<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use DateTimeImmutable;
use DateTimeInterface;
use JsonSerializable;
use PhrameCms\Core\Contract\DisplayableInterface;
use SensitiveParameter;

final readonly class User implements DisplayableInterface, JsonSerializable
{
    /**
     * @param list<string> $roleIds
     */
    public function __construct(
        public string $id,
        public string $username,
        public string $email,
        public bool $active,
        public array $roleIds,
        public DateTimeImmutable $createdAt,
        public DateTimeImmutable $updatedAt,
        #[SensitiveParameter]
        private ?string $passwordHash = null,
    ) {}

    public static function normalizeEmail(string $email): string
    {
        return strtolower(trim($email));
    }

    public function displayLabel(): string
    {
        $username = trim($this->username);

        return $username !== '' ? $username : $this->id;
    }

    public function passwordHash(): ?string
    {
        return $this->passwordHash;
    }

    /**
     * @return array{
     *     id: string,
     *     username: string,
     *     email: string,
     *     active: bool,
     *     role_ids: list<string>,
     *     created_at: string,
     *     updated_at: string,
     * }
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'username' => $this->username,
            'email' => $this->email,
            'active' => $this->active,
            'role_ids' => $this->roleIds,
            'created_at' => $this->createdAt->format(DateTimeInterface::ATOM),
            'updated_at' => $this->updatedAt->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * @return array{
     *     id: string,
     *     username: string,
     *     email: string,
     *     active: bool,
     *     role_ids: list<string>,
     *     created_at: string,
     *     updated_at: string,
     * }
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    /**
     * @return array{
     *     id: string,
     *     username: string,
     *     email: string,
     *     active: bool,
     *     role_ids: list<string>,
     *     created_at: string,
     *     updated_at: string,
     * }
     */
    public function __debugInfo(): array
    {
        return $this->toArray();
    }
}
