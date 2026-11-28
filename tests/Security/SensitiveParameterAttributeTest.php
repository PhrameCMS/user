<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Security;

use PhrameCms\User\Contract\AgentTokenRepositoryInterface;
use PhrameCms\User\Contract\TokenAuthenticatorInterface;
use PhrameCms\User\Model\AgentToken;
use PhrameCms\User\Model\IssuedAgentToken;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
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
        yield 'User::__construct($passwordHash)' => [User::class, '__construct', 'passwordHash'];
        yield 'AgentToken::__construct($tokenHash)' => [AgentToken::class, '__construct', 'tokenHash'];
        yield 'IssuedAgentToken::__construct($plaintextToken)' => [IssuedAgentToken::class, '__construct', 'plaintextToken'];
        yield 'TokenAuthenticatorInterface::authenticate($bearerToken)' => [TokenAuthenticatorInterface::class, 'authenticate', 'bearerToken'];
        yield 'AgentTokenRepositoryInterface::findByTokenHash($tokenHash)' => [AgentTokenRepositoryInterface::class, 'findByTokenHash', 'tokenHash'];
        yield 'DatabaseAgentTokenRepository::findByTokenHash($tokenHash)' => [DatabaseAgentTokenRepository::class, 'findByTokenHash', 'tokenHash'];
    }
}
