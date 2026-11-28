<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use SensitiveParameter;

final readonly class IssuedAgentToken
{
    public function __construct(
        public AgentToken $token,
        #[SensitiveParameter]
        public string $plaintextToken,
    ) {}
}
