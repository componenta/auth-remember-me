<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\DatabaseRememberMeManager;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class RotationExpiryTest extends TestCase
{
    /** @return iterable<string, array{string, string, int, bool}> */
    public static function writeDelays(): iterable
    {
        foreach (['rotate' => 'UPDATE', 'bind' => 'UPDATE', 'bind retry' => 'SELECT'] as $operation => $boundary) {
            yield $operation . ' finishes before expiry' => [$operation, $boundary, 29, true];
            yield $operation . ' finishes at expiry' => [$operation, $boundary, 30, false];
            yield $operation . ' finishes after expiry' => [$operation, $boundary, 31, false];
        }
    }

    /** @return iterable<string, array{int, bool}> */
    public static function issuanceDelays(): iterable
    {
        yield 'before expiry' => [29, true];
        yield 'at expiry' => [30, false];
        yield 'after expiry' => [31, false];
    }

    #[DataProvider('issuanceDelays')]
    public function testCreationDoesNotReturnExpiredPersistentGrant(int $delay, bool $accepted): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $session = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $previous = $manager->create($subject, $session);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (!$this->advanced && str_starts_with((string) $message, 'INSERT')) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);
        $grant = null;
        $failure = null;
        try {
            $grant = $manager->create($subject, $session, ttlSeconds: 30);
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertTrue($logger->advanced);
        self::assertSame($accepted, $grant !== null);
        if ($accepted) {
            self::assertNull($failure);
            self::assertNotNull($grant);
            self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($grant->credential));
        } else {
            self::assertInstanceOf(\RuntimeException::class, $failure);
            self::assertSame('Remember-me grant expired before issuance completed.', $failure->getMessage());
        }
        self::assertSame($accepted ? 2 : 1, $database->table('auth_remember_me_grants')->count());
        self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($previous->credential));
    }

    #[DataProvider('writeDelays')]
    public function testGrantMustRemainUnexpiredWhenRotationOrBindingCompletes(
        string $operation,
        string $boundary,
        int $delay,
        bool $accepted,
    ): void {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $grant = $manager->create(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            ttlSeconds: 30,
        );
        $rotation = $operation !== 'rotate' ? $manager->rotate($grant->credential) : null;
        $session = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe');

        if ($operation === 'bind retry') {
            self::assertInstanceOf(RememberMeRotation::class, $rotation);
            self::assertTrue($manager->bindRotation($rotation->state, $session));
        }

        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $boundary, $delay) extends AbstractLogger {
            public bool $advanced = false;

            public function __construct(
                private FrozenClock $clock,
                private string $boundary,
                private int $delay,
            ) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                if (!$this->advanced && str_starts_with((string) $message, $this->boundary)) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);

        if ($operation !== 'rotate') {
            self::assertInstanceOf(RememberMeRotation::class, $rotation);

            self::assertSame($accepted, $manager->bindRotation($rotation->state, $session));
            self::assertSame($accepted, $manager->bindRotation($rotation->state, $session));
        } else {
            self::assertSame($accepted, $manager->rotate($grant->credential) instanceof RememberMeRotation);

            if (!$accepted) {
                self::assertNull($manager->rotate($grant->credential));
            }
        }

        self::assertTrue($logger->advanced, 'The operation must cross the delayed database boundary.');
    }
}
