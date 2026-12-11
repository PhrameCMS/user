<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Security\ActorType;

final readonly class AuthenticatedActor implements ActorInterface, DisplayableInterface
{
    public const string ANONYMOUS_ACTOR_ID = 'anonymous';
    public const string ANONYMOUS_ROLE_ID = 'role_anonymous';
    public const string ANONYMOUS_ROLE_NAME = 'anonymous';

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

    public static function anonymous(): self
    {
        return new self(
            id: self::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: [self::ANONYMOUS_ROLE_ID],
            displayName: 'Anonymous',
        );
    }

    public function isAnonymous(): bool
    {
        return $this->id === self::ANONYMOUS_ACTOR_ID
            && $this->type === ActorType::Human
            && $this->roleIds === [self::ANONYMOUS_ROLE_ID]
            && $this->scopes === []
            && $this->sessionId === null
            && $this->onBehalfOf === null;
    }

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
