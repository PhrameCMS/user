<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Support;

use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Stringable;

final class SpyLoggerChannelFactory implements LoggerChannelFactoryInterface
{
    /** @var list<array{channel: string, level: string, message: string, context: array<array-key, mixed>}> */
    private array $records = [];

    /** @var array<string, LoggerInterface> */
    private array $channels = [];

    public function channel(string $channel): LoggerInterface
    {
        return $this->channels[$channel] ??= new class ($channel, $this) extends AbstractLogger {
            public function __construct(
                private readonly string $channel,
                private readonly SpyLoggerChannelFactory $factory,
            ) {}

            /**
             * @param array<array-key, mixed> $context
             */
            public function log(mixed $level, string|Stringable $message, array $context = []): void
            {
                $levelString = is_string($level) ? $level : get_debug_type($level);
                $this->factory->record($this->channel, $levelString, (string) $message, $context);
            }
        };
    }

    /**
     * @param array<array-key, mixed> $context
     */
    public function record(string $channel, string $level, string $message, array $context): void
    {
        $this->records[] = [
            'channel' => $channel,
            'level' => $level,
            'message' => $message,
            'context' => $context,
        ];
    }

    /**
     * @return list<array{channel: string, level: string, message: string, context: array<array-key, mixed>}>
     */
    public function records(): array
    {
        return $this->records;
    }

    public function clear(): void
    {
        $this->records = [];
    }
}
