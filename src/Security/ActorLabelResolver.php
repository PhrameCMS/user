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

        $key = self::cacheKey($trimmedId, $actorType);
        if (array_key_exists($key, $this->cache)) {
            return $this->cache[$key];
        }

        if ($actorType === null) {
            $fallback = $this->findTypedCachedLabel($trimmedId);
            if ($fallback !== null) {
                return $fallback;
            }
        }

        $resolved = $this->lookup($trimmedId, $actorType);
        $this->cache[$key] = $resolved;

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
                $this->cache[self::cacheKey($actorId, $actor->type()->value)] = $label;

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
                $this->cache[self::cacheKey($trimmedId, null)] = $trimmedLabel;
            }
        }
    }

    /**
     * @param iterable<User> $users
     */
    public function preloadUsers(iterable $users): void
    {
        foreach ($users as $user) {
            $this->cache[self::cacheKey($user->id, ActorType::Human->value)] = $user->displayLabel();
        }
    }

    /**
     * @param iterable<AgentToken> $tokens
     */
    public function preloadAgentTokens(iterable $tokens): void
    {
        foreach ($tokens as $token) {
            $this->cache[self::cacheKey($token->id, ActorType::Agent->value)] = $token->displayLabel();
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

    private function findTypedCachedLabel(string $trimmedId): ?string
    {
        if (str_starts_with($trimmedId, 'usr_')) {
            return $this->cache[self::cacheKey($trimmedId, ActorType::Human->value)] ?? null;
        }

        if (str_starts_with($trimmedId, 'tok_')) {
            return $this->cache[self::cacheKey($trimmedId, ActorType::Agent->value)] ?? null;
        }

        return $this->cache[self::cacheKey($trimmedId, ActorType::Human->value)]
            ?? $this->cache[self::cacheKey($trimmedId, ActorType::Agent->value)]
            ?? null;
    }

    private static function cacheKey(string $trimmedId, ?string $actorType): string
    {
        return ($actorType ?? '*') . "\0" . $trimmedId;
    }
}
