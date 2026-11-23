<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests;

use Composer\Autoload\ClassLoader;
use PhrameCms\Core\Kernel;
use PhrameCms\Database\Contract\ConnectionInterface;
use PhrameCms\Database\DatabaseModule;
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\MiddlewareInterface;

final class BootstrapSmokeTest extends TestCase
{
    public function testPsr4AutoloadingIsConfigured(): void
    {
        self::assertTrue(class_exists(self::class));

        $vendorDir = realpath(dirname(__DIR__) . '/vendor');
        self::assertNotFalse($vendorDir);

        $loaders = ClassLoader::getRegisteredLoaders();
        self::assertArrayHasKey($vendorDir, $loaders);

        $prefixes = $loaders[$vendorDir]->getPrefixesPsr4();
        self::assertArrayHasKey('PhrameCms\\User\\', $prefixes);
        self::assertArrayHasKey('PhrameCms\\User\\Tests\\', $prefixes);

        $expectedSrc = realpath(dirname(__DIR__) . '/src');
        $expectedTests = realpath(dirname(__DIR__) . '/tests');
        self::assertNotFalse($expectedSrc);
        self::assertNotFalse($expectedTests);

        $srcPaths = array_map(
            static fn(string $path): string|false => realpath($path),
            $prefixes['PhrameCms\\User\\'],
        );
        $testsPaths = array_map(
            static fn(string $path): string|false => realpath($path),
            $prefixes['PhrameCms\\User\\Tests\\'],
        );

        self::assertContains($expectedSrc, $srcPaths);
        self::assertContains($expectedTests, $testsPaths);
    }

    public function testCoreDatabaseAndRoutingDependenciesAreAutoloadable(): void
    {
        self::assertTrue(class_exists(Kernel::class));
        self::assertTrue(class_exists(DatabaseModule::class));
        self::assertTrue(interface_exists(ConnectionInterface::class));
        self::assertTrue(interface_exists(MiddlewareInterface::class));
    }
}
