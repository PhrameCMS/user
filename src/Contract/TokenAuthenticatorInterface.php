<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Security\AuthenticatedActor;
use SensitiveParameter;

interface TokenAuthenticatorInterface
{
    /**
     * @throws AuthenticationException
     */
    public function authenticate(#[SensitiveParameter] string $bearerToken, ?string $sessionId = null): AuthenticatedActor;
}
