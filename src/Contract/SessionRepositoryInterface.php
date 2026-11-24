<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use DateTimeImmutable;
use PhrameCms\User\Model\UserSession;
use SensitiveParameter;

interface SessionRepositoryInterface
{
    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?UserSession;

    public function findById(string $id): ?UserSession;

    public function save(UserSession $session, #[SensitiveParameter] string $tokenHash): void;

    public function revoke(string $sessionId, DateTimeImmutable $revokedAt): void;

    public function revokeAllForUser(string $userId, DateTimeImmutable $revokedAt): void;

    public function touchLastSeen(string $sessionId, DateTimeImmutable $seenAt): void;

    public function purgeExpired(DateTimeImmutable $now): int;
}
