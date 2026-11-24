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
     *         userId: string,
     *         expiresAt: string,
     *         revokedAt: string|null,
     *         lastSeenAt: string|null,
     *         createdAt: string,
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
