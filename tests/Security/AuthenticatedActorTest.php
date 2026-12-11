<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\DisplayableInterface;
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
        self::assertNull($actor->displayName());
        self::assertSame('system', $actor->displayLabel());
    }

    public function testDisplayNameAndDisplayLabelWithExplicitNullEmptyAndWhitespace(): void
    {
        $explicit = new AuthenticatedActor(
            id: 'usr-42',
            type: ActorType::Human,
            displayName: 'alice',
        );
        self::assertInstanceOf(DisplayableInterface::class, $explicit);
        self::assertSame('alice', $explicit->displayName());
        self::assertSame('alice', $explicit->displayLabel());

        $padded = new AuthenticatedActor(
            id: 'usr-43',
            type: ActorType::Human,
            displayName: '  alice  ',
        );
        self::assertSame('  alice  ', $padded->displayName());
        self::assertSame('alice', $padded->displayLabel());

        $explicitNull = new AuthenticatedActor(
            id: 'tok-9',
            type: ActorType::Agent,
            displayName: null,
        );
        self::assertNull($explicitNull->displayName());
        self::assertSame('tok-9', $explicitNull->displayLabel());

        $empty = new AuthenticatedActor(
            id: 'tok-10',
            type: ActorType::Agent,
            displayName: '',
        );
        self::assertSame('', $empty->displayName());
        self::assertSame('tok-10', $empty->displayLabel());

        $whitespace = new AuthenticatedActor(
            id: 'tok-11',
            type: ActorType::Agent,
            displayName: "  \t\n ",
        );
        self::assertSame("  \t\n ", $whitespace->displayName());
        self::assertSame('tok-11', $whitespace->displayLabel());
    }

    public function testAnonymousFactoryConstantsAndIsAnonymousContract(): void
    {
        self::assertSame('anonymous', AuthenticatedActor::ANONYMOUS_ACTOR_ID);
        self::assertSame('role_anonymous', AuthenticatedActor::ANONYMOUS_ROLE_ID);
        self::assertSame('anonymous', AuthenticatedActor::ANONYMOUS_ROLE_NAME);

        $anonymous = AuthenticatedActor::anonymous();
        self::assertSame('anonymous', $anonymous->id());
        self::assertSame(ActorType::Human, $anonymous->type());
        self::assertSame([], $anonymous->scopes());
        self::assertSame(['role_anonymous'], $anonymous->roleIds());
        self::assertNull($anonymous->onBehalfOf());
        self::assertNull($anonymous->sessionId());
        self::assertSame('Anonymous', $anonymous->displayName());
        self::assertSame('Anonymous', $anonymous->displayLabel());
        self::assertTrue($anonymous->isAnonymous());

        $manualAnonymous = new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        );
        self::assertTrue($manualAnonymous->isAnonymous());

        // Non-anonymous human, agent, and system actors must return false
        self::assertFalse((new AuthenticatedActor(
            id: 'usr-1',
            type: ActorType::Human,
            scopes: [],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Agent,
            scopes: [],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::System,
            scopes: [],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: [],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: ['role-other'],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID, 'role-editor'],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            roleIds: ['role-editor', AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: ['entity.content.article.read_published'],
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            sessionId: 'sess-123',
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());

        self::assertFalse((new AuthenticatedActor(
            id: AuthenticatedActor::ANONYMOUS_ACTOR_ID,
            type: ActorType::Human,
            scopes: [],
            onBehalfOf: 'usr-admin',
            roleIds: [AuthenticatedActor::ANONYMOUS_ROLE_ID],
        ))->isAnonymous());
    }
}
