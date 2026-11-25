<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use SensitiveParameter;

final readonly class IssuedOneTimeLoginToken
{
    public function __construct(
        public OneTimeLoginToken $token,
        #[SensitiveParameter]
        public string $plaintextToken,
    ) {}

    /**
     * @return array{token: OneTimeLoginToken, plaintextToken: string}
     */
    public function __debugInfo(): array
    {
        return [
            'token' => $this->token,
            'plaintextToken' => '[REDACTED]',
        ];
    }
}
