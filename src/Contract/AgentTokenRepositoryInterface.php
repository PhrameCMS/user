<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use DateTimeImmutable;
use PhrameCms\User\Model\AgentToken;
use SensitiveParameter;

interface AgentTokenRepositoryInterface
{
    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?AgentToken;

    public function findById(string $id): ?AgentToken;

    public function save(AgentToken $token): void;

    public function revoke(string $id, DateTimeImmutable $revokedAt): void;

    public function touchLastUsed(string $id, DateTimeImmutable $lastUsedAt): void;

    /**
     * @return list<AgentToken>
     */
    public function list(int $limit = 50, int $offset = 0): array;
}
