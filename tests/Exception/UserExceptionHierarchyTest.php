<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Exception;

use PhrameCms\Core\Contract\ClientErrorExceptionInterface;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Exception\DomainErrorCategory;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\InvalidUserStateException;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\ResourceNotFoundException;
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
        $notFoundException = new ResourceNotFoundException('not found');
        $conflictException = new ResourceConflictException('conflict');
        $duplicateException = new DuplicateUserException('duplicate');
        $invalidStateException = new InvalidUserStateException('invalid state');
        $expiredException = new TokenExpiredException('expired');
        $revokedException = new TokenRevokedException('revoked');

        self::assertInstanceOf(CoreException::class, $userException);
        self::assertInstanceOf(UserException::class, $authException);
        self::assertInstanceOf(UserException::class, $notFoundException);
        self::assertInstanceOf(UserException::class, $conflictException);
        self::assertInstanceOf(UserException::class, $duplicateException);
        self::assertInstanceOf(ResourceConflictException::class, $duplicateException);
        self::assertInstanceOf(UserException::class, $invalidStateException);
        self::assertInstanceOf(AuthenticationException::class, $expiredException);
        self::assertInstanceOf(AuthenticationException::class, $revokedException);
    }

    public function testClientErrorSubclassesExposeMatchingDomainErrorCategories(): void
    {
        $notFoundException = new ResourceNotFoundException('User "usr-missing" was not found.');
        $conflictException = new ResourceConflictException('A role with name "editor" already exists.');
        $duplicateException = new DuplicateUserException('A user with username "alice" already exists.');
        $invalidStateException = new InvalidUserStateException('Cannot deactivate the last active admin user.');

        self::assertInstanceOf(ClientErrorExceptionInterface::class, $notFoundException);
        self::assertSame(DomainErrorCategory::NotFound, $notFoundException->errorCategory());

        self::assertInstanceOf(ClientErrorExceptionInterface::class, $conflictException);
        self::assertSame(DomainErrorCategory::Conflict, $conflictException->errorCategory());

        self::assertInstanceOf(ClientErrorExceptionInterface::class, $duplicateException);
        self::assertSame(DomainErrorCategory::Conflict, $duplicateException->errorCategory());

        self::assertInstanceOf(ClientErrorExceptionInterface::class, $invalidStateException);
        self::assertSame(DomainErrorCategory::InvalidState, $invalidStateException->errorCategory());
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
