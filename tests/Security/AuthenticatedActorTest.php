<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;

final class AuthenticatedActorTest extends TestCase
{
    public function testHumanActorExposesRolesAndOptionalScopes(): void
    {
        $actor = new AuthenticatedActor(
            id: 'usr-42',
            type: ActorType::Human,
            scopes: ['user.read'],
            onBehalfOf: null,
            sessionId: 'sess-human-1',
            roleIds: ['role-admin', 'role-editor'],
        );

        self::assertInstanceOf(ActorInterface::class, $actor);
        self::assertSame('usr-42', $actor->id());
        self::assertSame(ActorType::Human, $actor->type());
        self::assertSame(['user.read'], $actor->scopes());
        self::assertNull($actor->onBehalfOf());
        self::assertSame('sess-human-1', $actor->sessionId());
        self::assertSame(['role-admin', 'role-editor'], $actor->roleIds());
    }

    public function testAgentActorExposesScopesOnBehalfOfAndSessionId(): void
    {
        $actor = new AuthenticatedActor(
            id: 'tok-7',
            type: ActorType::Agent,
            scopes: ['entity.content.article.create_draft', 'config.read'],
            onBehalfOf: 'usr-42',
            sessionId: 'mcp-session-99',
        );

        self::assertSame('tok-7', $actor->id());
        self::assertSame(ActorType::Agent, $actor->type());
        self::assertSame(['entity.content.article.create_draft', 'config.read'], $actor->scopes());
        self::assertSame('usr-42', $actor->onBehalfOf());
        self::assertSame('mcp-session-99', $actor->sessionId());
        self::assertSame([], $actor->roleIds());
    }

    public function testDefaultsForMinimalActor(): void
    {
        $actor = new AuthenticatedActor('system', ActorType::System);

        self::assertSame('system', $actor->id());
        self::assertSame(ActorType::System, $actor->type());
        self::assertSame([], $actor->scopes());
        self::assertNull($actor->onBehalfOf());
        self::assertNull($actor->sessionId());
        self::assertSame([], $actor->roleIds());
    }
}
