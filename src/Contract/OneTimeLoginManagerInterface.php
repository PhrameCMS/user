<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\IssuedOneTimeLoginToken;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Model\RedeemedOneTimeLogin;
use PhrameCms\User\Security\SessionManager;
use SensitiveParameter;

interface OneTimeLoginManagerInterface
{
    /**
     * @throws UserException
     */
    public function issue(
        string $userId,
        OneTimeLoginPurpose $purpose = OneTimeLoginPurpose::Login,
        int $ttlSeconds = 900,
        ?string $redirectPath = null,
    ): IssuedOneTimeLoginToken;

    /**
     * Validates a one-time login token without consuming it.
     *
     * @throws AuthenticationException
     */
    public function peek(#[SensitiveParameter] string $plaintextToken): OneTimeLoginToken;

    /**
     * Atomically consumes a valid one-time login token and mints a fresh user session.
     *
     * @throws AuthenticationException
     * @throws UserException
     */
    public function redeem(
        #[SensitiveParameter]
        string $plaintextToken,
        int $sessionTtlSeconds = SessionManager::DEFAULT_TTL_SECONDS,
    ): RedeemedOneTimeLogin;

    public function revokeAllForUser(string $userId, ?OneTimeLoginPurpose $purpose = null): void;

    public function purgeExpired(): int;
}
