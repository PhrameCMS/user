<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use DateTimeImmutable;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use SensitiveParameter;

interface OneTimeLoginTokenRepositoryInterface
{
    public function save(OneTimeLoginToken $token, #[SensitiveParameter] string $tokenHash): void;

    public function findByTokenHash(#[SensitiveParameter] string $tokenHash): ?OneTimeLoginToken;

    public function consumeIfUnused(string $id, DateTimeImmutable $consumedAt): bool;

    public function revokeAllForUser(
        string $userId,
        DateTimeImmutable $revokedAt,
        ?OneTimeLoginPurpose $purpose = null,
    ): void;

    public function purgeExpired(DateTimeImmutable $now): int;
}
