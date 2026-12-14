<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use SensitiveParameter;

final readonly class IssuedSession
{
    public function __construct(
        public UserSession $session,
        #[SensitiveParameter]
        public string $plaintextToken,
    ) {}

    /**
     * @return array{
     *     session: array{
     *         id: string,
     *         user_id: string,
     *         expires_at: string,
     *         revoked_at: string|null,
     *         last_seen_at: string|null,
     *         created_at: string,
     *     },
     * }
     */
    public function __debugInfo(): array
    {
        return [
            'session' => $this->session->toArray(),
        ];
    }
}
