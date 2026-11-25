<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

final readonly class RedeemedOneTimeLogin
{
    public function __construct(
        public IssuedSession $session,
        public User $user,
        public OneTimeLoginToken $token,
    ) {}
}
