<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\User;

final class ActorLabelResolver
{
    /** @var array<string, string> */
    private array $cache = [];

    public function __construct(
        private readonly ?UserRepositoryInterface $userRepository = null,
        private readonly ?AgentTokenRepositoryInterface $agentTokenRepository = null,
    ) {}

    public function resolve(string $actorId, ?string $actorType = null): string
    {
        $trimmedId = trim($actorId);
        if ($trimmedId === '') {
            return '';
        }

        if (array_key_exists($trimmedId, $this->cache)) {
            return $this->cache[$trimmedId];
        }

        $resolved = $this->lookup($trimmedId, $actorType);
        $this->cache[$trimmedId] = $resolved;

        return $resolved;
    }

    public function resolveNullable(?string $actorId, ?string $actorType = null): ?string
    {
        if ($actorId === null) {
            return null;
        }

        $trimmedId = trim($actorId);

        return $trimmedId !== '' ? $this->resolve($trimmedId, $actorType) : null;
    }

    public function resolveActor(ActorInterface $actor): string
    {
        if ($actor instanceof DisplayableInterface) {
            $label = trim($actor->displayLabel());
            $actorId = trim($actor->id());
            if ($label !== '' && $label !== $actorId) {
                $this->cache[$actorId] = $label;

                return $label;
            }
        }

        return $this->resolve($actor->id(), $actor->type()->value);
    }

    /**
     * Preloads already-fetched actor ID => display label pairs into the per-request cache.
     *
     * @param array<string, string> $labels
     */
    public function preload(array $labels): void
    {
        foreach ($labels as $id => $label) {
            $trimmedId = trim($id);
            $trimmedLabel = trim($label);
            if ($trimmedId !== '' && $trimmedLabel !== '') {
                $this->cache[$trimmedId] = $trimmedLabel;
            }
        }
    }

    /**
     * @param iterable<User> $users
     */
    public function preloadUsers(iterable $users): void
    {
        foreach ($users as $user) {
            $this->cache[$user->id] = $user->displayLabel();
        }
    }

    /**
     * @param iterable<AgentToken> $tokens
     */
    public function preloadAgentTokens(iterable $tokens): void
    {
        foreach ($tokens as $token) {
            $this->cache[$token->id] = $token->displayLabel();
        }
    }

    public function clear(): void
    {
        $this->cache = [];
    }

    private function lookup(string $actorId, ?string $actorType): string
    {
        if ($actorType === ActorType::System->value || $actorId === ActorType::System->value) {
            return $actorId;
        }

        if ($actorType === ActorType::Human->value) {
            return $this->lookupUser($actorId) ?? $actorId;
        }

        if ($actorType === ActorType::Agent->value) {
            return $this->lookupAgentToken($actorId) ?? $actorId;
        }

        if (str_starts_with($actorId, 'usr_')) {
            return $this->lookupUser($actorId) ?? $actorId;
        }

        if (str_starts_with($actorId, 'tok_')) {
            return $this->lookupAgentToken($actorId) ?? $actorId;
        }

        return $this->lookupUser($actorId)
            ?? $this->lookupAgentToken($actorId)
            ?? $actorId;
    }

    private function lookupUser(string $actorId): ?string
    {
        $user = $this->userRepository?->findById($actorId);

        return $user?->displayLabel();
    }

    private function lookupAgentToken(string $actorId): ?string
    {
        $token = $this->agentTokenRepository?->findById($actorId);

        return $token?->displayLabel();
    }
}
