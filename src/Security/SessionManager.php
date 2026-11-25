<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use DateInterval;
use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AuthenticatedSession;
use PhrameCms\User\Model\IssuedSession;
use PhrameCms\User\Model\UserSession;
use Psr\Clock\ClockInterface;
use SensitiveParameter;

final readonly class SessionManager implements SessionAuthenticatorInterface
{
    public const int DEFAULT_TTL_SECONDS = 28800;

    /**
     * Valid Argon2id hash of a non-secret dummy string used for constant-time
     * password verification when a username does not exist or has no password hash.
     */
    private const string DUMMY_PASSWORD_HASH = '$argon2id$v=19$m=65536,t=4,p=1$YS9PNklPZDlwenREUTZtUA$TopMvaXmq8tt8cGNcebHRmdxI4SsaN12q2RIgyB/Pi8';

    private ClockInterface $clock;

    public function __construct(
        private SessionRepositoryInterface $sessions,
        private UserRepositoryInterface $users,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @throws AuthenticationException
     * @throws UserException
     */
    public function loginWithPassword(
        string $username,
        #[SensitiveParameter]
        string $password,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
    ): IssuedSession {
        if ($ttlSeconds <= 0) {
            throw new UserException('Session TTL must be a positive integer.');
        }

        $user = $username !== '' ? $this->users->findByUsername($username) : null;
        $storedHash = $user?->passwordHash();
        $hasRealPassword = $storedHash !== null && $storedHash !== '';
        $hashToVerify = $hasRealPassword ? $storedHash : self::DUMMY_PASSWORD_HASH;

        $verified = password_verify($password, $hashToVerify);

        if ($user === null || !$hasRealPassword || !$verified || !$user->active || $password === '') {
            throw new AuthenticationException('Invalid credentials.');
        }

        $now = $this->clock->now();
        $expiresAt = $now->add(new DateInterval(sprintf('PT%dS', $ttlSeconds)));

        $plaintextToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $plaintextToken);
        $csrfToken = bin2hex(random_bytes(32));
        $sessionId = 'sess_' . bin2hex(random_bytes(16));

        $session = new UserSession(
            id: $sessionId,
            userId: $user->id,
            csrfToken: $csrfToken,
            expiresAt: $expiresAt,
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $now,
            tokenHash: $tokenHash,
        );

        $this->sessions->save($session, $tokenHash);

        return new IssuedSession($session, $plaintextToken);
    }

    /**
     * @throws AuthenticationException
     */
    public function authenticate(#[SensitiveParameter] string $sessionToken): AuthenticatedSession
    {
        if ($sessionToken === '') {
            throw new AuthenticationException('Invalid session token.');
        }

        $candidateHash = hash('sha256', $sessionToken);
        $session = $this->sessions->findByTokenHash($candidateHash);

        if ($session === null) {
            throw new AuthenticationException('Invalid session token.');
        }

        $storedHash = $session->tokenHash();
        if ($storedHash === null || !hash_equals($storedHash, $candidateHash)) {
            throw new AuthenticationException('Invalid session token.');
        }

        if ($session->revokedAt !== null) {
            throw new TokenRevokedException('Session has been revoked.');
        }

        $now = $this->clock->now();
        if ($session->expiresAt <= $now) {
            throw new TokenExpiredException('Session has expired.');
        }

        $user = $this->users->findById($session->userId);
        if ($user === null || !$user->active) {
            throw new AuthenticationException('Session user is inactive or does not exist.');
        }

        $this->sessions->touchLastSeen($session->id, $now);

        $updatedSession = new UserSession(
            id: $session->id,
            userId: $session->userId,
            csrfToken: $session->csrfToken,
            expiresAt: $session->expiresAt,
            revokedAt: $session->revokedAt,
            lastSeenAt: $now,
            createdAt: $session->createdAt,
            tokenHash: $storedHash,
        );

        $actor = new AuthenticatedActor(
            id: $user->id,
            type: ActorType::Human,
            scopes: [],
            onBehalfOf: null,
            sessionId: $session->id,
            roleIds: $user->roleIds,
            displayName: $user->displayLabel(),
        );

        return new AuthenticatedSession($updatedSession, $actor);
    }

    public function logout(#[SensitiveParameter] string $sessionToken): void
    {
        if ($sessionToken === '') {
            return;
        }

        $candidateHash = hash('sha256', $sessionToken);
        $session = $this->sessions->findByTokenHash($candidateHash);

        if ($session === null) {
            return;
        }

        $storedHash = $session->tokenHash();
        if ($storedHash === null || !hash_equals($storedHash, $candidateHash)) {
            return;
        }

        $this->sessions->revoke($session->id, $this->clock->now());
    }

    public function verifyCsrf(UserSession $session, #[SensitiveParameter] string $candidateToken): bool
    {
        if ($session->csrfToken === '' || $candidateToken === '') {
            return false;
        }

        return hash_equals($session->csrfToken, $candidateToken);
    }
}
