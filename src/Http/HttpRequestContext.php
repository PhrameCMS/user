<?php

declare(strict_types=1);

namespace PhrameCms\User\Http;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\UserSession;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Immutable request-scoped context extracted from an authenticated PSR-7 HTTP request.
 */
final readonly class HttpRequestContext
{
    public const string CORRELATION_ID_ATTRIBUTE = 'phrame.correlation_id';
    public const string DEFAULT_CORRELATION_ID = 'http-request';
    public const int MAX_CORRELATION_ID_LENGTH = 191;

    /**
     * @throws UserException
     */
    public function __construct(
        public ActorInterface $actor,
        public ?UserSession $session,
        public string $correlationId,
    ) {
        if (trim($correlationId) === '') {
            throw new UserException('HTTP request correlation ID must not be empty.');
        }

        if (
            strlen($correlationId) > self::MAX_CORRELATION_ID_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $correlationId) === 1
            || preg_match('//u', $correlationId) !== 1
        ) {
            throw new UserException(sprintf(
                'HTTP request correlation ID must be valid UTF-8 without control characters and at most %d bytes.',
                self::MAX_CORRELATION_ID_LENGTH,
            ));
        }
    }

    /**
     * Extracts the authenticated actor, optional user session, and correlation ID
     * from an authenticated PSR-7 request.
     *
     * @throws UserException If no authenticated ActorInterface is present on the request.
     */
    public static function fromRequest(
        ServerRequestInterface $request,
        string $defaultCorrelationId = self::DEFAULT_CORRELATION_ID,
    ): self {
        $actorAttr = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
        if (!$actorAttr instanceof ActorInterface) {
            throw new UserException('Authenticated actor is required to build an HTTP request context.');
        }

        $sessionAttr = $request->getAttribute(SessionAuthMiddleware::SESSION_ATTRIBUTE);
        $session = $sessionAttr instanceof UserSession ? $sessionAttr : null;

        $correlationAttr = $request->getAttribute(self::CORRELATION_ID_ATTRIBUTE);
        if (is_string($correlationAttr) && trim($correlationAttr) !== '') {
            $correlationId = trim($correlationAttr);
        } elseif (trim($defaultCorrelationId) !== '') {
            $correlationId = trim($defaultCorrelationId);
        } else {
            $correlationId = self::DEFAULT_CORRELATION_ID;
        }

        return new self(
            actor: $actorAttr,
            session: $session,
            correlationId: $correlationId,
        );
    }

    /**
     * Builds an OperationBus ExecutionContext for the authenticated actor.
     */
    public function toExecutionContext(bool $dryRun = false, ?string $idempotencyKey = null): ExecutionContext
    {
        return new ExecutionContext(
            actor: $this->actor,
            correlationId: $this->correlationId,
            dryRun: $dryRun,
            idempotencyKey: $idempotencyKey,
        );
    }

    /**
     * Returns the current session CSRF token, or an empty string when no session is attached.
     */
    public function csrfToken(): string
    {
        return $this->session !== null ? $this->session->csrfToken : '';
    }
}
