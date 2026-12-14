<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Exception;

use PhrameCms\Core\Contract\ClientErrorExceptionInterface;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Exception\DomainErrorCategory;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\TokenExpiredException;
use PhrameCms\User\Exception\TokenRevokedException;
use PhrameCms\User\Exception\UserException;
use PHPUnit\Framework\TestCase;

final class UserExceptionHierarchyTest extends TestCase
{
    public function testExceptionInheritanceHierarchy(): void
    {
        $userException = new UserException('base');
        $authException = new AuthenticationException('auth');
        $duplicateException = new DuplicateUserException('duplicate');
        $expiredException = new TokenExpiredException('expired');
        $revokedException = new TokenRevokedException('revoked');

        self::assertInstanceOf(CoreException::class, $userException);
        self::assertInstanceOf(UserException::class, $authException);
        self::assertInstanceOf(UserException::class, $duplicateException);
        self::assertInstanceOf(AuthenticationException::class, $expiredException);
        self::assertInstanceOf(AuthenticationException::class, $revokedException);
    }

    public function testDuplicateUserExceptionImplementsClientErrorExceptionInterfaceAsConflict(): void
    {
        $duplicateException = new DuplicateUserException('A user with username "alice" already exists.');

        self::assertInstanceOf(ClientErrorExceptionInterface::class, $duplicateException);
        self::assertSame(DomainErrorCategory::Conflict, $duplicateException->errorCategory());
    }

    public function testBaseAndAuthExceptionsAreNotClassifiedAsClientErrors(): void
    {
        $nonClientErrorClasses = [
            UserException::class,
            AuthenticationException::class,
            TokenExpiredException::class,
            TokenRevokedException::class,
        ];

        foreach ($nonClientErrorClasses as $exceptionClass) {
            self::assertFalse(
                is_a($exceptionClass, ClientErrorExceptionInterface::class, true),
                sprintf('"%s" must not implement ClientErrorExceptionInterface.', $exceptionClass),
            );
        }
    }
}
