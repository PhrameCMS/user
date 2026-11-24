<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use PhrameCms\User\Security\AuthenticatedActor;

final readonly class AuthenticatedSession
{
    public function __construct(
        public UserSession $session,
        public AuthenticatedActor $actor,
    ) {}
}
