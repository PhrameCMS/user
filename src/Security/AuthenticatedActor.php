<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Security\ActorType;

final readonly class AuthenticatedActor implements ActorInterface, DisplayableInterface
{
    /**
     * @param list<string> $scopes
     * @param list<string> $roleIds
     */
    public function __construct(
        private string $id,
        private ActorType $type,
        private array $scopes = [],
        private ?string $onBehalfOf = null,
        private ?string $sessionId = null,
        private array $roleIds = [],
        private ?string $displayName = null,
    ) {}

    public function id(): string
    {
        return $this->id;
    }

    public function displayName(): ?string
    {
        return $this->displayName;
    }

    public function displayLabel(): string
    {
        $displayName = trim($this->displayName ?? '');

        return $displayName !== '' ? $displayName : $this->id;
    }

    public function type(): ActorType
    {
        return $this->type;
    }

    /**
     * @return list<string>
     */
    public function scopes(): array
    {
        return $this->scopes;
    }

    public function onBehalfOf(): ?string
    {
        return $this->onBehalfOf;
    }

    public function sessionId(): ?string
    {
        return $this->sessionId;
    }

    /**
     * @return list<string>
     */
    public function roleIds(): array
    {
        return $this->roleIds;
    }
}
