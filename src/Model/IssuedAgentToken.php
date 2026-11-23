<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

final readonly class IssuedAgentToken
{
    public function __construct(
        public AgentToken $token,
        public string $plaintextToken,
    ) {}
}
