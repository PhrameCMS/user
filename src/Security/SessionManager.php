<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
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
use Psr\Log\LoggerInterface;
use SensitiveParameter;

final readonly class SessionManager implements SessionAuthenticatorInterface
{
    public const string LOG_CHANNEL = 'user';
    public const int DEFAULT_TTL_SECONDS = SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS;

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
        private ?LoggerChannelFactoryInterface $loggerFactory = null,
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
        SessionIssuer::assertValidTtl($ttlSeconds);

        $user = $username !== '' ? $this->users->findByUsername($username) : null;
        $storedHash = $user?->passwordHash();
        $hasRealPassword = $storedHash !== null && $storedHash !== '';
        $hashToVerify = $hasRealPassword ? $storedHash : self::DUMMY_PASSWORD_HASH;

        $verified = password_verify($password, $hashToVerify);

        if ($user === null || !$hasRealPassword || !$verified || !$user->active || $password === '') {
            $reason = match (true) {
                $user === null => 'unknown_user',
                !$user->active => 'inactive_user',
                !$hasRealPassword => 'missing_password',
                default => 'invalid_password',
            };
            $this->logPasswordLoginFailure($user?->id, $username, $reason);

            throw new AuthenticationException('Invalid credentials.');
        }

        return SessionIssuer::issue(
            sessions: $this->sessions,
            userId: $user->id,
            ttlSeconds: $ttlSeconds,
            now: $this->clock->now(),
        );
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

    private function logger(): ?LoggerInterface
    {
        return $this->loggerFactory?->channel(self::LOG_CHANNEL);
    }

    private function logPasswordLoginFailure(?string $userId, string $username, string $reason): void
    {
        $this->logger()?->notice('Password login failed.', [
            'user_id' => $userId,
            'identifier' => strtolower(trim($username)),
            'reason' => $reason,
        ]);
    }
}
