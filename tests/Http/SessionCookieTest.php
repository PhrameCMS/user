<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Http;

use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Http\SessionCookie;
use PHPUnit\Framework\TestCase;

final class SessionCookieTest extends TestCase
{
    public function testBuildSetCookieHeaderFormatsStrictAttributes(): void
    {
        $secureHeader = SessionCookie::buildSetCookieHeader(
            name: SessionCookie::DEFAULT_NAME,
            value: 'abcdef0123456789',
            maxAgeSeconds: 28800,
        );
        self::assertSame(
            'phrame_session=abcdef0123456789; Max-Age=28800; HttpOnly; SameSite=Lax; Path=/; Secure',
            $secureHeader,
        );

        $insecureHeader = SessionCookie::buildSetCookieHeader(
            name: 'custom_session',
            value: 'token-value_123',
            maxAgeSeconds: 0,
            path: '/admin',
            secure: false,
            sameSite: 'Strict',
        );
        self::assertSame(
            'custom_session=token-value_123; Max-Age=0; HttpOnly; SameSite=Strict; Path=/admin',
            $insecureHeader,
        );

        self::assertSame(
            'phrame_session=abcdef0123456789; Max-Age=60; HttpOnly; SameSite=None; Path=/; Secure',
            SessionCookie::buildSetCookieHeader('phrame_session', 'abcdef0123456789', 60, secure: true, sameSite: 'None'),
        );
    }

    public function testClearCookieHeaderFormatsExpiredCookie(): void
    {
        self::assertSame(
            'phrame_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Lax; Path=/; Secure',
            SessionCookie::clearCookieHeader(),
        );

        self::assertSame(
            'admin_sess=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Strict; Path=/admin',
            SessionCookie::clearCookieHeader(
                name: 'admin_sess',
                path: '/admin',
                secure: false,
                sameSite: 'Strict',
            ),
        );
    }

    public function testRejectsInvalidCookieParameters(): void
    {
        $invalidCalls = [
            static fn(): string => SessionCookie::buildSetCookieHeader('', 'abc', 60),
            static fn(): string => SessionCookie::buildSetCookieHeader("bad\r\nname", 'abc', 60),
            static fn(): string => SessionCookie::buildSetCookieHeader('bad;name', 'abc', 60),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', '', 60),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', "bad;value", 60),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', "bad\nvalue", 60),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', -1),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', 60, path: 'admin'),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', 60, path: '/admin;foo'),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', 60, path: "/admin\r\n"),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', 60, sameSite: 'Invalid'),
            static fn(): string => SessionCookie::buildSetCookieHeader('phrame_session', 'abc', 60, secure: false, sameSite: 'None'),
            static fn(): string => SessionCookie::clearCookieHeader(name: 'bad name'),
            static fn(): string => SessionCookie::clearCookieHeader(path: 'no-leading-slash'),
            static fn(): string => SessionCookie::clearCookieHeader(sameSite: 'lax'),
            static fn(): string => SessionCookie::clearCookieHeader(secure: false, sameSite: 'None'),
        ];

        foreach ($invalidCalls as $index => $call) {
            try {
                $call();
                self::fail(sprintf('Expected UserException for invalid case #%d.', $index));
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
