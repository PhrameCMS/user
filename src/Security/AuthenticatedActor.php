<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Security\ActorType;

final readonly class AuthenticatedActor implements ActorInterface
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
    ) {}

    public function id(): string
    {
        return $this->id;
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
