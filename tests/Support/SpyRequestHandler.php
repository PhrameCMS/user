<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Support;

use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\SessionAuthMiddleware;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class SpyRequestHandler implements RequestHandlerInterface
{
    public bool $called = false;
    public mixed $capturedActor = null;
    public mixed $capturedSession = null;

    public function __construct(
        private readonly ResponseFactoryInterface $responseFactory,
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $this->called = true;
        $this->capturedActor = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
        $this->capturedSession = $request->getAttribute(SessionAuthMiddleware::SESSION_ATTRIBUTE);

        return $this->responseFactory->createResponse(200);
    }
}
