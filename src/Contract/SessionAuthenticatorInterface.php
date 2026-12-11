<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AuthenticatedSession;
use PhrameCms\User\Model\IssuedSession;
use PhrameCms\User\Model\UserSession;
use SensitiveParameter;

interface SessionAuthenticatorInterface
{
    public const int DEFAULT_TTL_SECONDS = 28800;

    /**
     * @throws AuthenticationException
     * @throws UserException
     */
    public function loginWithPassword(
        string $username,
        #[SensitiveParameter]
        string $password,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
    ): IssuedSession;

    /**
     * @throws AuthenticationException
     */
    public function authenticate(#[SensitiveParameter] string $sessionToken): AuthenticatedSession;

    public function logout(#[SensitiveParameter] string $sessionToken): void;

    public function verifyCsrf(UserSession $session, #[SensitiveParameter] string $candidateToken): bool;
}
