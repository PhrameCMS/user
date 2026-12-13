<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use DateInterval;
use DateTimeInterface;
use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\AuditLoggerInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\OneTimeLoginManagerInterface;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\IssuedOneTimeLoginToken;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Model\RedeemedOneTimeLogin;
use PhrameCms\User\Model\User;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use SensitiveParameter;

final readonly class OneTimeLoginManager implements OneTimeLoginManagerInterface
{
    public const string LOG_CHANNEL = 'user';
    public const int DEFAULT_TTL_SECONDS = 900;
    public const int MAX_TTL_SECONDS = 86400;
    public const int MAX_REDIRECT_PATH_LENGTH = 255;

    private ClockInterface $clock;

    public function __construct(
        private OneTimeLoginTokenRepositoryInterface $tokens,
        private SessionRepositoryInterface $sessions,
        private UserRepositoryInterface $users,
        ?ClockInterface $clock = null,
        private ?AuditLoggerInterface $auditLogger = null,
        private ?LoggerChannelFactoryInterface $loggerFactory = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @throws UserException
     */
    public function issue(
        string $userId,
        OneTimeLoginPurpose $purpose = OneTimeLoginPurpose::Login,
        int $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        ?string $redirectPath = null,
    ): IssuedOneTimeLoginToken {
        if ($ttlSeconds <= 0 || $ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new UserException(sprintf(
                'One-time login TTL must be between 1 and %d seconds.',
                self::MAX_TTL_SECONDS,
            ));
        }

        $validatedRedirectPath = self::normalizeRedirectPath($redirectPath);

        $user = $this->users->findById($userId);
        if ($user === null) {
            throw new UserException(sprintf('User "%s" was not found.', $userId));
        }

        if (!$user->active) {
            throw new UserException(sprintf('Cannot issue one-time login token for inactive user "%s".', $userId));
        }

        $now = $this->clock->now();
        $expiresAt = $now->add(new DateInterval(sprintf('PT%dS', $ttlSeconds)));

        $plaintextToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $plaintextToken);
        $tokenId = 'otl_' . bin2hex(random_bytes(16));

        $token = new OneTimeLoginToken(
            id: $tokenId,
            userId: $user->id,
            purpose: $purpose,
            expiresAt: $expiresAt,
            consumedAt: null,
            createdAt: $now,
            redirectPath: $validatedRedirectPath,
            tokenHash: $tokenHash,
        );

        $this->tokens->save($token, $tokenHash);

        $this->recordAudit(
            operation: 'user.one_time_login.issue',
            actorId: 'system',
            actorType: ActorType::System,
            userId: $user->id,
            sessionId: null,
            metadata: [
                'token_id' => $token->id,
                'user_id' => $user->id,
                'purpose' => $purpose->value,
                'expires_at' => $expiresAt->format(DateTimeInterface::ATOM),
            ],
        );

        return new IssuedOneTimeLoginToken($token, $plaintextToken);
    }

    /**
     * @throws AuthenticationException
     */
    public function peek(#[SensitiveParameter] string $plaintextToken): OneTimeLoginToken
    {
        [$token] = $this->resolveValidToken($plaintextToken);

        return $token;
    }

    /**
     * @throws AuthenticationException
     * @throws UserException
     */
    public function redeem(
        #[SensitiveParameter]
        string $plaintextToken,
        int $sessionTtlSeconds = SessionAuthenticatorInterface::DEFAULT_TTL_SECONDS,
    ): RedeemedOneTimeLogin {
        SessionIssuer::assertValidTtl($sessionTtlSeconds);

        [$token, $user] = $this->resolveValidToken($plaintextToken);
        $now = $this->clock->now();

        if (!$this->tokens->consumeIfUnused($token->id, $now)) {
            $this->logOneTimeLoginFailure('reused', $token->id, $token->userId, $token->purpose->value);

            throw new TokenRevokedException('One-time login token has already been used.');
        }

        $issuedSession = SessionIssuer::issue(
            sessions: $this->sessions,
            userId: $user->id,
            ttlSeconds: $sessionTtlSeconds,
            now: $now,
        );

        $consumedToken = new OneTimeLoginToken(
            id: $token->id,
            userId: $token->userId,
            purpose: $token->purpose,
            expiresAt: $token->expiresAt,
            consumedAt: $now,
            createdAt: $token->createdAt,
            redirectPath: $token->redirectPath,
            tokenHash: $token->tokenHash(),
        );

        $this->recordAudit(
            operation: 'user.one_time_login.redeem',
            actorId: $user->id,
            actorType: ActorType::Human,
            userId: $user->id,
            sessionId: $issuedSession->session->id,
            metadata: [
                'token_id' => $token->id,
                'user_id' => $user->id,
                'purpose' => $token->purpose->value,
                'expires_at' => $token->expiresAt->format(DateTimeInterface::ATOM),
            ],
        );

        $this->logger()?->info('One-time login token redeemed.', [
            'token_id' => $token->id,
            'user_id' => $user->id,
            'purpose' => $token->purpose->value,
            'session_id' => $issuedSession->session->id,
        ]);

        return new RedeemedOneTimeLogin(
            session: $issuedSession,
            user: $user,
            token: $consumedToken,
        );
    }

    public function revokeAllForUser(string $userId, ?OneTimeLoginPurpose $purpose = null): void
    {
        $this->tokens->revokeAllForUser($userId, $this->clock->now(), $purpose);
    }

    public function purgeExpired(): int
    {
        return $this->tokens->purgeExpired($this->clock->now());
    }

    /**
     * @return array{OneTimeLoginToken, User}
     *
     * @throws AuthenticationException
     */
    private function resolveValidToken(#[SensitiveParameter] string $plaintextToken): array
    {
        if ($plaintextToken === '') {
            $this->logOneTimeLoginFailure('invalid');

            throw new AuthenticationException('Invalid one-time login token.');
        }

        $candidateHash = hash('sha256', $plaintextToken);
        $token = $this->tokens->findByTokenHash($candidateHash);

        if ($token === null) {
            $this->logOneTimeLoginFailure('invalid');

            throw new AuthenticationException('Invalid one-time login token.');
        }

        $storedHash = $token->tokenHash();
        if ($storedHash === null || !hash_equals($storedHash, $candidateHash)) {
            $this->logOneTimeLoginFailure('invalid', $token->id, $token->userId, $token->purpose->value);

            throw new AuthenticationException('Invalid one-time login token.');
        }

        if ($token->consumedAt !== null) {
            $this->logOneTimeLoginFailure('reused', $token->id, $token->userId, $token->purpose->value);

            throw new TokenRevokedException('One-time login token has already been used.');
        }

        $now = $this->clock->now();
        if ($token->expiresAt <= $now) {
            $this->logOneTimeLoginFailure('expired', $token->id, $token->userId, $token->purpose->value);

            throw new TokenExpiredException('One-time login token has expired.');
        }

        $user = $this->users->findById($token->userId);
        if ($user === null || !$user->active) {
            $this->logOneTimeLoginFailure('inactive_user', $token->id, $token->userId, $token->purpose->value);

            throw new AuthenticationException('One-time login user is inactive or does not exist.');
        }

        return [$token, $user];
    }

    /**
     * @throws UserException
     */
    private static function normalizeRedirectPath(?string $redirectPath): ?string
    {
        if ($redirectPath === null) {
            return null;
        }

        if (
            $redirectPath === ''
            || strlen($redirectPath) > self::MAX_REDIRECT_PATH_LENGTH
            || !str_starts_with($redirectPath, '/')
            || str_starts_with($redirectPath, '//')
            || str_contains($redirectPath, '\\')
            || preg_match('/[\x00-\x1F\x7F]/', $redirectPath) === 1
        ) {
            throw new UserException('Redirect path must be a safe relative path starting with "/".');
        }

        return $redirectPath;
    }

    /**
     * @param array<string, mixed> $metadata
     */
    private function recordAudit(
        string $operation,
        string $actorId,
        ActorType $actorType,
        string $userId,
        ?string $sessionId,
        array $metadata,
    ): void {
        if ($this->auditLogger === null) {
            return;
        }

        $this->auditLogger->record(new AuditRecord(
            id: 'aud_' . bin2hex(random_bytes(16)),
            occurredAt: $this->clock->now(),
            actorId: $actorId,
            actorType: $actorType,
            onBehalfOf: null,
            sessionId: $sessionId,
            operation: $operation,
            target: 'user:' . $userId,
            dryRun: false,
            success: true,
            metadata: $metadata,
        ));
    }

    private function logger(): ?LoggerInterface
    {
        return $this->loggerFactory?->channel(self::LOG_CHANNEL);
    }

    private function logOneTimeLoginFailure(
        string $reason,
        ?string $tokenId = null,
        ?string $userId = null,
        ?string $purpose = null,
    ): void {
        $this->logger()?->warning('One-time login token validation failed.', [
            'reason' => $reason,
            'token_id' => $tokenId,
            'user_id' => $userId,
            'purpose' => $purpose,
        ]);
    }
}
