<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\RememberMeCredential;
use PHPUnit\Framework\TestCase;

final class RememberMeCredentialTest extends TestCase
{
    public function testSuccessorKeepsSelectorAndRotatesValidator(): void
    {
        $credential = RememberMeCredential::generate();
        $successor = $credential->successor();

        self::assertSame($credential->selector(), $successor->selector());
        self::assertNotSame($credential->validator(), $successor->validator());
        self::assertStringNotContainsString(
            $credential->toString(),
            json_encode($credential->__debugInfo(), JSON_THROW_ON_ERROR),
        );
        self::assertStringNotContainsString(
            $credential->toString(),
            json_encode($credential, JSON_THROW_ON_ERROR),
        );
        self::assertNotInstanceOf(\Stringable::class, $credential);
    }

    public function testWireFormatAndRotationRemainStable(): void
    {
        $credential = RememberMeCredential::generate();
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\z/D', $credential->toString());
        self::assertSame($credential->toString(), RememberMeCredential::fromString($credential->toString())->toString());
        $presented = str_repeat('b', 22) . '.' . str_repeat('a', 43);
        $parsed = RememberMeCredential::fromString($presented);
        self::assertSame($presented, $parsed->toString());
        self::assertSame($parsed->selector(), $parsed->successor()->selector());
        foreach (['', $presented . '.', str_repeat('b', 21) . '.' . str_repeat('a', 43),
            str_repeat('b', 22) . '.' . str_repeat('a', 42) . '=',
            str_repeat('b', 22) . '.' . str_repeat('a', 42) . "\n"] as $value) {
            try {
                RememberMeCredential::fromString($value);
                self::fail('Malformed remember-me credential accepted.');
            } catch (\InvalidArgumentException) {
                self::assertTrue(true);
            }
        }
    }
}
