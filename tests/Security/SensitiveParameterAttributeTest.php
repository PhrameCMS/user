<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\OneTimeLoginManagerInterface;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\SessionCookie;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\IssuedAgentToken;
use PhrameCms\User\Model\IssuedOneTimeLoginToken;
use PhrameCms\User\Model\IssuedSession;
use PhrameCms\User\Model\OneTimeLoginToken;
use PhrameCms\User\Model\User;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Operation\UserCreateOperation;
use PhrameCms\User\Operation\UserSetPasswordOperation;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseOneTimeLoginTokenRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\OneTimeLoginManager;
use PhrameCms\User\Security\PasswordHasher;
use PhrameCms\User\Security\SessionManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ReflectionParameter;
use SensitiveParameter;

final class SensitiveParameterAttributeTest extends TestCase
{
    /**
     * @param class-string $className
     */
    #[DataProvider('sensitiveParameterTargetsProvider')]
    public function testTargetParameterCarriesSensitiveParameterAttribute(
        string $className,
        string $methodName,
        string $parameterName,
    ): void {
        $method = new ReflectionMethod($className, $methodName);
        $matched = array_values(array_filter(
            $method->getParameters(),
            static fn(ReflectionParameter $parameter): bool => $parameter->getName() === $parameterName,
        ));

        self::assertCount(
            1,
            $matched,
            sprintf('Expected parameter $%s on %s::%s().', $parameterName, $className, $methodName),
        );
        self::assertNotEmpty(
            $matched[0]->getAttributes(SensitiveParameter::class),
            sprintf('Expected #[SensitiveParameter] on %s::%s($%s).', $className, $methodName, $parameterName),
        );
    }

    /**
     * @return iterable<string, array{0: class-string, 1: string, 2: string}>
     */
    public static function sensitiveParameterTargetsProvider(): iterable
    {
        // Models
        yield 'User::__construct($passwordHash)' => [User::class, '__construct', 'passwordHash'];
        yield 'AgentToken::__construct($tokenHash)' => [AgentToken::class, '__construct', 'tokenHash'];
        yield 'IssuedAgentToken::__construct($plaintextToken)' => [IssuedAgentToken::class, '__construct', 'plaintextToken'];
        yield 'UserSession::__construct($csrfToken)' => [UserSession::class, '__construct', 'csrfToken'];
        yield 'UserSession::__construct($tokenHash)' => [UserSession::class, '__construct', 'tokenHash'];
        yield 'IssuedSession::__construct($plaintextToken)' => [IssuedSession::class, '__construct', 'plaintextToken'];
        yield 'OneTimeLoginToken::__construct($tokenHash)' => [OneTimeLoginToken::class, '__construct', 'tokenHash'];
        yield 'IssuedOneTimeLoginToken::__construct($plaintextToken)' => [IssuedOneTimeLoginToken::class, '__construct', 'plaintextToken'];

        // Contracts
        yield 'TokenAuthenticatorInterface::authenticate($bearerToken)' => [TokenAuthenticatorInterface::class, 'authenticate', 'bearerToken'];
        yield 'AgentTokenRepositoryInterface::findByTokenHash($tokenHash)' => [AgentTokenRepositoryInterface::class, 'findByTokenHash', 'tokenHash'];
        yield 'SessionAuthenticatorInterface::loginWithPassword($password)' => [SessionAuthenticatorInterface::class, 'loginWithPassword', 'password'];
        yield 'SessionAuthenticatorInterface::authenticate($sessionToken)' => [SessionAuthenticatorInterface::class, 'authenticate', 'sessionToken'];
        yield 'SessionAuthenticatorInterface::logout($sessionToken)' => [SessionAuthenticatorInterface::class, 'logout', 'sessionToken'];
        yield 'SessionAuthenticatorInterface::verifyCsrf($candidateToken)' => [SessionAuthenticatorInterface::class, 'verifyCsrf', 'candidateToken'];
        yield 'SessionRepositoryInterface::findByTokenHash($tokenHash)' => [SessionRepositoryInterface::class, 'findByTokenHash', 'tokenHash'];
        yield 'SessionRepositoryInterface::save($tokenHash)' => [SessionRepositoryInterface::class, 'save', 'tokenHash'];
        yield 'OneTimeLoginManagerInterface::peek($plaintextToken)' => [OneTimeLoginManagerInterface::class, 'peek', 'plaintextToken'];
        yield 'OneTimeLoginManagerInterface::redeem($plaintextToken)' => [OneTimeLoginManagerInterface::class, 'redeem', 'plaintextToken'];
        yield 'OneTimeLoginTokenRepositoryInterface::save($tokenHash)' => [OneTimeLoginTokenRepositoryInterface::class, 'save', 'tokenHash'];
        yield 'OneTimeLoginTokenRepositoryInterface::findByTokenHash($tokenHash)' => [OneTimeLoginTokenRepositoryInterface::class, 'findByTokenHash', 'tokenHash'];

        // Security managers
        yield 'AgentTokenManager::authenticate($bearerToken)' => [AgentTokenManager::class, 'authenticate', 'bearerToken'];
        yield 'AgentTokenManager::extractSafePrefix($bearerToken)' => [AgentTokenManager::class, 'extractSafePrefix', 'bearerToken'];
        yield 'SessionManager::loginWithPassword($password)' => [SessionManager::class, 'loginWithPassword', 'password'];
        yield 'SessionManager::authenticate($sessionToken)' => [SessionManager::class, 'authenticate', 'sessionToken'];
        yield 'SessionManager::logout($sessionToken)' => [SessionManager::class, 'logout', 'sessionToken'];
        yield 'SessionManager::verifyCsrf($candidateToken)' => [SessionManager::class, 'verifyCsrf', 'candidateToken'];
        yield 'OneTimeLoginManager::peek($plaintextToken)' => [OneTimeLoginManager::class, 'peek', 'plaintextToken'];
        yield 'OneTimeLoginManager::redeem($plaintextToken)' => [OneTimeLoginManager::class, 'redeem', 'plaintextToken'];
        yield 'OneTimeLoginManager::resolveValidToken($plaintextToken)' => [OneTimeLoginManager::class, 'resolveValidToken', 'plaintextToken'];
        yield 'PasswordHasher::hash($plaintextPassword)' => [PasswordHasher::class, 'hash', 'plaintextPassword'];
        yield 'PasswordHasher::verify($plaintextPassword)' => [PasswordHasher::class, 'verify', 'plaintextPassword'];
        yield 'PasswordHasher::verify($passwordHash)' => [PasswordHasher::class, 'verify', 'passwordHash'];

        // Repositories
        yield 'DatabaseUserRepository::hashPassword($plaintextPassword)' => [DatabaseUserRepository::class, 'hashPassword', 'plaintextPassword'];
        yield 'DatabaseUserRepository::verifyPassword($plaintextPassword)' => [DatabaseUserRepository::class, 'verifyPassword', 'plaintextPassword'];
        yield 'DatabaseAgentTokenRepository::findByTokenHash($tokenHash)' => [DatabaseAgentTokenRepository::class, 'findByTokenHash', 'tokenHash'];
        yield 'DatabaseSessionRepository::findByTokenHash($tokenHash)' => [DatabaseSessionRepository::class, 'findByTokenHash', 'tokenHash'];
        yield 'DatabaseSessionRepository::save($tokenHash)' => [DatabaseSessionRepository::class, 'save', 'tokenHash'];
        yield 'DatabaseOneTimeLoginTokenRepository::save($tokenHash)' => [DatabaseOneTimeLoginTokenRepository::class, 'save', 'tokenHash'];
        yield 'DatabaseOneTimeLoginTokenRepository::findByTokenHash($tokenHash)' => [DatabaseOneTimeLoginTokenRepository::class, 'findByTokenHash', 'tokenHash'];

        // Operations & HTTP
        yield 'UserCreateOperation::execute($input)' => [UserCreateOperation::class, 'execute', 'input'];
        yield 'UserSetPasswordOperation::execute($input)' => [UserSetPasswordOperation::class, 'execute', 'input'];
        yield 'BearerAuthMiddleware::extractBearerToken($headerValue)' => [BearerAuthMiddleware::class, 'extractBearerToken', 'headerValue'];
        yield 'SessionCookie::buildSetCookieHeader($value)' => [SessionCookie::class, 'buildSetCookieHeader', 'value'];
        yield 'SessionCookie::assertValidValue($value)' => [SessionCookie::class, 'assertValidValue', 'value'];
    }
}
