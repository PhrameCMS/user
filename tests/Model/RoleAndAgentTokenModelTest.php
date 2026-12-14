<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Model;

use DateTimeImmutable;
use JsonSerializable;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\IssuedAgentToken;
use PhrameCms\User\Model\Role;
use PHPUnit\Framework\TestCase;

final class RoleAndAgentTokenModelTest extends TestCase
{
    public function testRoleToArrayAndJsonSerialization(): void
    {
        $role = new Role(
            id: 'role-editor',
            name: 'editor',
            label: 'Content Editor',
            permissions: ['entity.content.article.create', 'entity.content.article.publish'],
        );

        self::assertInstanceOf(JsonSerializable::class, $role);

        $expected = [
            'id' => 'role-editor',
            'name' => 'editor',
            'label' => 'Content Editor',
            'permissions' => ['entity.content.article.create', 'entity.content.article.publish'],
        ];

        self::assertSame($expected, $role->toArray());
        self::assertSame($expected, $role->jsonSerialize());

        $roleWithoutPermissions = new Role('role-viewer', 'viewer', 'Viewer');
        self::assertSame([], $roleWithoutPermissions->permissions);
    }

    public function testAgentTokenToArrayOmitsTokenHashAndSerializesPopulatedTimestamps(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-23T08:00:00+00:00');
        $expiresAt = new DateTimeImmutable('2026-12-23T08:00:00+00:00');
        $revokedAt = new DateTimeImmutable('2026-11-24T09:30:00+00:00');
        $lastUsedAt = new DateTimeImmutable('2026-11-23T12:15:45+00:00');
        $secretHash = hash('sha256', 'phm_agent_secret_value_for_test');

        $token = new AgentToken(
            id: 'tok-1',
            name: 'ci-content-bot',
            tokenPrefix: 'phm_agent_ab',
            scopes: ['entity.content.article.create_draft', 'config.read'],
            onBehalfOf: 'usr-1',
            expiresAt: $expiresAt,
            revokedAt: $revokedAt,
            lastUsedAt: $lastUsedAt,
            createdAt: $createdAt,
            tokenHash: $secretHash,
        );

        self::assertInstanceOf(JsonSerializable::class, $token);
        self::assertSame($secretHash, $token->tokenHash());

        $expected = [
            'id' => 'tok-1',
            'name' => 'ci-content-bot',
            'token_prefix' => 'phm_agent_ab',
            'scopes' => ['entity.content.article.create_draft', 'config.read'],
            'on_behalf_of' => 'usr-1',
            'expires_at' => '2026-12-23T08:00:00+00:00',
            'revoked_at' => '2026-11-24T09:30:00+00:00',
            'last_used_at' => '2026-11-23T12:15:45+00:00',
            'created_at' => '2026-11-23T08:00:00+00:00',
        ];

        $array = $token->toArray();
        self::assertSame($expected, $array);
        self::assertArrayNotHasKey('tokenHash', $array);
        self::assertArrayNotHasKey('token_hash', $array);
        self::assertArrayNotHasKey('plaintextToken', $array);
        self::assertArrayNotHasKey('plaintext_token', $array);

        self::assertSame($expected, $token->jsonSerialize());
        self::assertSame($expected, $token->__debugInfo());

        $encoded = json_encode($token, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretHash, $encoded);
        self::assertStringNotContainsString('tokenHash', $encoded);
    }

    public function testAgentTokenToArrayHandlesNullOptionalFieldsAndIssuedWrapper(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-23T10:00:00+00:00');
        $token = new AgentToken(
            id: 'tok-2',
            name: 'readonly-agent',
            tokenPrefix: 'phm_agent_cd',
            scopes: ['config.read'],
            onBehalfOf: null,
            expiresAt: null,
            revokedAt: null,
            lastUsedAt: null,
            createdAt: $createdAt,
        );

        self::assertNull($token->tokenHash());
        self::assertSame([
            'id' => 'tok-2',
            'name' => 'readonly-agent',
            'token_prefix' => 'phm_agent_cd',
            'scopes' => ['config.read'],
            'on_behalf_of' => null,
            'expires_at' => null,
            'revoked_at' => null,
            'last_used_at' => null,
            'created_at' => '2026-11-23T10:00:00+00:00',
        ], $token->toArray());

        $plaintext = 'phm_agent_cd_full_plaintext_token_once';
        $issued = new IssuedAgentToken($token, $plaintext);

        self::assertSame($token, $issued->token);
        self::assertSame($plaintext, $issued->plaintextToken);
        self::assertStringNotContainsString($plaintext, json_encode($issued->token, JSON_THROW_ON_ERROR));

        $debugInfo = $issued->__debugInfo();
        self::assertSame($token, $debugInfo['token']);
        self::assertSame('[REDACTED]', $debugInfo['plaintext_token']);
        $printed = print_r($issued, true);
        self::assertStringContainsString('[REDACTED]', $printed);
        self::assertStringNotContainsString($plaintext, $printed);
    }

    public function testRoleDisplayLabelPrefersLabelThenNameThenId(): void
    {
        $withLabel = new Role('role-1', 'editor', 'Content Editor');
        self::assertInstanceOf(DisplayableInterface::class, $withLabel);
        self::assertSame('Content Editor', $withLabel->displayLabel());

        $withPaddedLabel = new Role('role-2', 'editor', '  Content Editor  ');
        self::assertSame('Content Editor', $withPaddedLabel->displayLabel());

        $emptyLabel = new Role('role-3', 'editor', '');
        self::assertSame('editor', $emptyLabel->displayLabel());

        $whitespaceLabel = new Role('role-4', '  editor  ', "  \t ");
        self::assertSame('editor', $whitespaceLabel->displayLabel());

        $emptyLabelAndName = new Role('role-5', '', '');
        self::assertSame('role-5', $emptyLabelAndName->displayLabel());

        $whitespaceLabelAndName = new Role('role-6', '   ', '   ');
        self::assertSame('role-6', $whitespaceLabelAndName->displayLabel());
    }

    public function testAgentTokenDisplayLabelReturnsTrimmedNameOrFallsBackToId(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-23T10:00:00+00:00');

        $named = new AgentToken('tok-1', 'ci-content-bot', 'phm_agent_ab', [], null, null, null, null, $createdAt);
        self::assertInstanceOf(DisplayableInterface::class, $named);
        self::assertSame('ci-content-bot', $named->displayLabel());

        $padded = new AgentToken('tok-2', '  ci-content-bot  ', 'phm_agent_cd', [], null, null, null, null, $createdAt);
        self::assertSame('ci-content-bot', $padded->displayLabel());

        $empty = new AgentToken('tok-3', '', 'phm_agent_ef', [], null, null, null, null, $createdAt);
        self::assertSame('tok-3', $empty->displayLabel());

        $whitespace = new AgentToken('tok-4', "  \t\n ", 'phm_agent_gh', [], null, null, null, null, $createdAt);
        self::assertSame('tok-4', $whitespace->displayLabel());
    }
}
