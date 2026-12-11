<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use DateInterval;
use DateTimeImmutable;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\IssuedSession;
use PhrameCms\User\Model\UserSession;

/**
 * @internal Shared session-minting helper for SessionManager and OneTimeLoginManager.
 */
final readonly class SessionIssuer
{
    /**
     * @throws UserException
     */
    public static function assertValidTtl(int $ttlSeconds): void
    {
        if ($ttlSeconds <= 0) {
            throw new UserException('Session TTL must be a positive integer.');
        }
    }

    /**
     * @throws UserException
     */
    public static function issue(
        SessionRepositoryInterface $sessions,
        string $userId,
        int $ttlSeconds,
        DateTimeImmutable $now,
    ): IssuedSession {
        self::assertValidTtl($ttlSeconds);

        $expiresAt = $now->add(new DateInterval(sprintf('PT%dS', $ttlSeconds)));

        $plaintextToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $plaintextToken);
        $csrfToken = bin2hex(random_bytes(32));
        $sessionId = 'sess_' . bin2hex(random_bytes(16));

        $session = new UserSession(
            id: $sessionId,
            userId: $userId,
            csrfToken: $csrfToken,
            expiresAt: $expiresAt,
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $now,
            tokenHash: $tokenHash,
        );

        $sessions->save($session, $tokenHash);

        return new IssuedSession($session, $plaintextToken);
    }
}
