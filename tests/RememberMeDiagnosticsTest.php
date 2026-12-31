<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Auth\RememberMe\RememberMeGrant;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\RememberMeRotationState;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RememberMeDiagnosticsTest extends TestCase
{
    public static function invalidRotationState(): iterable
    {
        yield 'non-canonical selector hash' => [str_repeat('A', 64), 1];
        yield 'zero generation' => [str_repeat('a', 64), 0];
    }

    #[DataProvider('invalidRotationState')]
    public function testRotationStateRejectsInvalidMetadata(string $selectorHash, int $generation): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $session = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Remember-me rotation state is invalid.');
        new RememberMeRotationState($subject, $session, $selectorHash, $generation, new DateTimeImmutable('2030-01-02T00:00:00Z'));
    }

    public function testGrantAndRotationKeepLiveCredentialsOutOfDiagnostics(): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $session = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $credential = RememberMeCredential::generate();
        $expiresAt = new DateTimeImmutable('2030-01-02T00:00:00Z');
        $grant = new RememberMeGrant($subject, $session, $credential, $expiresAt);
        $state = new RememberMeRotationState(
            $subject, $session, hash('sha256', $credential->selector()), 1, $expiresAt,
        );
        $successor = $credential->successor();
        $rotation = new RememberMeRotation($state, $successor);

        self::assertSame($credential, $grant->credential);
        self::assertSame($successor, $rotation->successorCredential);
        self::assertSame([
            'subjectId' => $subject->toString(),
            'sessionId' => $session->toString(),
            'credential' => '[REDACTED]',
            'expiresAt' => $expiresAt->format(DATE_ATOM),
        ], $grant->__debugInfo());
        self::assertSame([
            'state' => RememberMeRotationState::class,
            'successorCredential' => '[REDACTED]',
        ], $rotation->__debugInfo());
    }
}
