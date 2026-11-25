<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use DateTimeImmutable;
use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\IssuedAgentToken;
use Psr\Clock\ClockInterface;
use SensitiveParameter;

final readonly class AgentTokenManager implements TokenAuthenticatorInterface
{
    public const string TOKEN_PREFIX = 'phm_agent_';

    private ClockInterface $clock;

    public function __construct(
        private AgentTokenRepositoryInterface $tokens,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    /**
     * @param list<string> $scopes
     * @throws UserException
     */
    public function issue(
        string $name,
        array $scopes,
        ?string $onBehalfOf = null,
        ?DateTimeImmutable $expiresAt = null,
        ?string $id = null,
    ): IssuedAgentToken {
        if (trim($name) === '') {
            throw new UserException('Agent token name cannot be empty.');
        }

        $plaintextToken = self::TOKEN_PREFIX . bin2hex(random_bytes(32));
        $tokenPrefix = substr($plaintextToken, 0, 12);
        $tokenHash = hash('sha256', $plaintextToken);
        $tokenId = $id ?? 'tok_' . bin2hex(random_bytes(16));

        $token = new AgentToken(
            id: $tokenId,
            name: $name,
            tokenPrefix: $tokenPrefix,
            scopes: array_values($scopes),
            onBehalfOf: $onBehalfOf,
            expiresAt: $expiresAt,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $this->clock->now(),
            tokenHash: $tokenHash,
        );

        $this->tokens->save($token);

        return new IssuedAgentToken($token, $plaintextToken);
    }

    public function revoke(string $id): void
    {
        $this->tokens->revoke($id, $this->clock->now());
    }

    /**
     * @throws AuthenticationException
     */
    public function authenticate(
        #[SensitiveParameter]
        string $bearerToken,
        ?string $sessionId = null,
    ): AuthenticatedActor {
        if ($bearerToken === '' || !str_starts_with($bearerToken, self::TOKEN_PREFIX)) {
            throw new AuthenticationException('Invalid agent bearer token.');
        }

        $candidateHash = hash('sha256', $bearerToken);
        $token = $this->tokens->findByTokenHash($candidateHash);

        if ($token === null) {
            throw new AuthenticationException('Invalid agent bearer token.');
        }

        $storedHash = $token->tokenHash();
        if ($storedHash === null || !hash_equals($storedHash, $candidateHash)) {
            throw new AuthenticationException('Invalid agent bearer token.');
        }

        if ($token->revokedAt !== null) {
            throw new TokenRevokedException('Agent token has been revoked.');
        }

        $now = $this->clock->now();
        if ($token->expiresAt !== null && $token->expiresAt <= $now) {
            throw new TokenExpiredException('Agent token has expired.');
        }

        $this->tokens->touchLastUsed($token->id, $now);

        return new AuthenticatedActor(
            id: $token->id,
            type: ActorType::Agent,
            scopes: $token->scopes,
            onBehalfOf: $token->onBehalfOf,
            sessionId: $sessionId,
            displayName: $token->displayLabel(),
        );
    }
}
