<?php

declare(strict_types=1);

namespace PhrameCms\User\Http;

use PhrameCms\Routing\Route;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Security\AuthenticatedActor;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use SensitiveParameter;

final readonly class BearerAuthMiddleware implements MiddlewareInterface
{
    public const string ACTOR_ATTRIBUTE = 'phrame.actor';
    public const string ANONYMOUS_ATTRIBUTE = 'phrame.anonymous';
    public const string ROUTE_ATTRIBUTE = 'phrame.route';
    public const string SESSION_ID_HEADER = 'X-Session-Id';
    public const int MAX_SESSION_ID_LENGTH = 191;
    public const string PROBLEM_CONTENT_TYPE = 'application/problem+json';
    public const string UNAUTHORIZED_TYPE = 'https://phramecms.dev/problems/unauthorized';
    public const string BAD_REQUEST_TYPE = 'https://phramecms.dev/problems/bad-request';

    public function __construct(
        private TokenAuthenticatorInterface $authenticator,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
    ) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $request = $request
            ->withoutAttribute(self::ACTOR_ATTRIBUTE)
            ->withoutAttribute(self::ANONYMOUS_ATTRIBUTE);

        if (self::isSessionAuthRoute($request)) {
            return $handler->handle($request);
        }

        $authorizationHeaders = $request->getHeader('Authorization');

        if ($authorizationHeaders === []) {
            if (self::isPublicRoute($request)) {
                return $handler->handle($request);
            }

            if (self::isOptionalAuthRoute($request)) {
                return $handler->handle(
                    $request
                        ->withAttribute(self::ACTOR_ATTRIBUTE, AuthenticatedActor::anonymous())
                        ->withAttribute(self::ANONYMOUS_ATTRIBUTE, true),
                );
            }

            return $this->unauthorizedResponse($request, 'Authentication required.');
        }

        if (count($authorizationHeaders) > 1) {
            return $this->unauthorizedResponse($request, 'Invalid authorization header.');
        }

        $bearerToken = self::extractBearerToken($authorizationHeaders[0]);
        if ($bearerToken === null) {
            return $this->unauthorizedResponse($request, 'Invalid authorization header.');
        }

        $sessionId = self::extractSessionId($request);
        if ($sessionId === false) {
            return $this->badRequestResponse($request, 'Invalid X-Session-Id header.');
        }

        try {
            $actor = $this->authenticator->authenticate($bearerToken, $sessionId);
        } catch (AuthenticationException) {
            return $this->unauthorizedResponse($request, 'Invalid, expired, or revoked bearer token.');
        }

        return $handler->handle($request->withAttribute(self::ACTOR_ATTRIBUTE, $actor));
    }

    private static function extractBearerToken(#[SensitiveParameter] string $headerValue): ?string
    {
        $trimmed = trim($headerValue);
        if (preg_match('/\ABearer[ \t]+([^\s]+)\z/i', $trimmed, $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    private static function extractSessionId(ServerRequestInterface $request): string|false|null
    {
        $sessionIdHeaders = $request->getHeader(self::SESSION_ID_HEADER);
        if ($sessionIdHeaders === []) {
            return null;
        }

        if (count($sessionIdHeaders) > 1) {
            return false;
        }

        $rawSessionId = trim($sessionIdHeaders[0]);
        if ($rawSessionId === '') {
            return null;
        }

        if (
            strlen($rawSessionId) > self::MAX_SESSION_ID_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $rawSessionId) === 1
            || preg_match('//u', $rawSessionId) !== 1
        ) {
            return false;
        }

        return $rawSessionId;
    }

    private static function isPublicRoute(ServerRequestInterface $request): bool
    {
        $meta = self::extractRouteMeta($request);

        return ($meta['public'] ?? null) === true;
    }

    private static function isOptionalAuthRoute(ServerRequestInterface $request): bool
    {
        $meta = self::extractRouteMeta($request);

        return ($meta['optional_auth'] ?? null) === true;
    }

    private static function isSessionAuthRoute(ServerRequestInterface $request): bool
    {
        $meta = self::extractRouteMeta($request);

        return ($meta['auth'] ?? null) === 'session';
    }

    /**
     * @return array<mixed>
     */
    private static function extractRouteMeta(ServerRequestInterface $request): array
    {
        $route = $request->getAttribute(self::ROUTE_ATTRIBUTE);

        if ($route instanceof Route) {
            return $route->meta;
        }

        if (is_array($route)) {
            $meta = $route['meta'] ?? null;
            if (is_array($meta)) {
                return $meta;
            }
        }

        return [];
    }

    private function unauthorizedResponse(ServerRequestInterface $request, string $detail): ResponseInterface
    {
        $problem = [
            'type' => self::UNAUTHORIZED_TYPE,
            'title' => 'Unauthorized',
            'status' => 401,
            'detail' => $detail,
        ];

        $path = $request->getUri()->getPath();
        if ($path !== '') {
            $problem['instance'] = $path;
        }

        $payload = json_encode(
            $problem,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE,
        );

        return $this->responseFactory
            ->createResponse(401)
            ->withHeader('Content-Type', self::PROBLEM_CONTENT_TYPE)
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('WWW-Authenticate', 'Bearer')
            ->withBody($this->streamFactory->createStream($payload));
    }

    private function badRequestResponse(ServerRequestInterface $request, string $detail): ResponseInterface
    {
        $problem = [
            'type' => self::BAD_REQUEST_TYPE,
            'title' => 'Bad Request',
            'status' => 400,
            'detail' => $detail,
        ];

        $path = $request->getUri()->getPath();
        if ($path !== '') {
            $problem['instance'] = $path;
        }

        $payload = json_encode(
            $problem,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE,
        );

        return $this->responseFactory
            ->createResponse(400)
            ->withHeader('Content-Type', self::PROBLEM_CONTENT_TYPE)
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streamFactory->createStream($payload));
    }
}
