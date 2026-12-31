<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\RememberMeCookieGrant;
use Componenta\Auth\RememberMe\RememberMeCookieTransport;
use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Clock\FrozenClock;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\RememberMe\RememberMePresentedCredential;
use DateTimeImmutable;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

final class RememberMeCookieTransportTest extends TestCase
{
    public function testPersistentCookieUsesHostSecurityAttributes(): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $transport = new RememberMeCookieTransport($clock);
        $response = $transport->store(
            new ServerRequest('GET', '/'),
            new Response(),
            new RememberMeCookieGrant(
                RememberMeCredential::generate(),
                new DateTimeImmutable('2030-01-31T00:00:00+00:00'),
            ),
        );
        $cookie = $response->getHeaderLine('Set-Cookie');

        self::assertStringContainsString('__Host-auth_remember=', $cookie);
        self::assertStringContainsString('Path=/', $cookie);
        self::assertStringContainsString('Secure', $cookie);
        self::assertStringContainsString('HttpOnly', $cookie);
        self::assertStringContainsString('SameSite=Lax', $cookie);
        self::assertStringContainsString('Max-Age=2592000', $cookie);
        self::assertStringNotContainsString('Domain=', $cookie);
    }

    public function testWireCookieIsAuthoritativeAndDecodedExactlyOnce(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $credential = RememberMeCredential::generate();
        $other = RememberMeCredential::generate();
        $request = (new ServerRequest('GET', '/'))->withCookieParams([
            $transport->name => $other->toString(),
        ]);
        self::assertSame($other->toString(), $transport->extract($request)->credential->toString());
        $wire = str_replace('.', '%2E', $credential->toString());
        $request = $request->withHeader('Cookie', $transport->name . '=' . $wire);
        self::assertSame($credential->toString(), $transport->extract($request)->credential->toString());
        self::assertNull($transport->extract($request->withHeader('Cookie', 'other=x')));
    }

    public function testAmbiguousWireCookieDoesNotFallBackToParameters(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $value = RememberMeCredential::generate()->toString();
        $request = (new ServerRequest('GET', '/'))->withCookieParams([$transport->name => $value])
            ->withHeader('Cookie', [$transport->name . '=' . $value, $transport->name . '=' . $value]);

        $this->expectException(\Componenta\Auth\Http\Exception\InvalidPayloadException::class);
        $transport->extract($request);
    }

    public function testMalformedWireCookieDoesNotFallBackToParameters(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $value = RememberMeCredential::generate()->toString();
        $request = (new ServerRequest('GET', '/'))->withCookieParams([$transport->name => $value])
            ->withHeader('Cookie', $transport->name . '=' . str_replace('.', '%252E', $value));

        $this->expectException(\Componenta\Auth\Http\Exception\InvalidPayloadException::class);
        $transport->extract($request);
    }

    public function testRemovalAndExpiredGrantReplaceOnlyMatchingCookie(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'), sameSite: 'strict');
        $request = new ServerRequest('GET', '/');
        $unrelated = 'other=1; Path=/; Secure';
        $response = (new Response())->withHeader('Set-Cookie', [
            $unrelated, $transport->name . '=old; Path=/; Secure; HttpOnly',
        ]);
        $removed = $transport->remove($request, $response)->getHeader('Set-Cookie');
        $expired = $transport->store($request, $response, new RememberMeCookieGrant(
            RememberMeCredential::generate(), new DateTimeImmutable('2030-01-01T00:00:00Z'),
        ))->getHeader('Set-Cookie');
        self::assertSame($removed, $expired);
        self::assertCount(2, $removed);
        self::assertContains($unrelated, $removed);
        $deletion = implode("\n", $removed);
        self::assertStringContainsString('Max-Age=0', $deletion);
        self::assertStringContainsString('SameSite=Strict', $deletion);
        self::assertStringContainsString('Expires=Thu, 01 Jan 1970 00:00:00 GMT', $deletion);
    }

    public function testConflictingCredentialScopeIsRejected(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $response = (new Response())->withHeader('Set-Cookie', $transport->name . '=old; Path=/other; Secure');
        $this->expectException(\Componenta\Auth\Http\Exception\TransportException::class);
        $transport->remove(new ServerRequest('GET', '/'), $response);
    }

    public function testInvalidParsedCookieIsRejected(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $request = (new ServerRequest('GET', '/'))->withCookieParams([$transport->name => ['invalid']]);
        $this->expectException(\Componenta\Auth\Http\Exception\InvalidPayloadException::class);
        $transport->extract($request);
    }

    public function testExplicitEmptyWireFieldsNeverRestoreParsedCredentials(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $value = RememberMeCredential::generate()->toString();
        $request = (new ServerRequest('GET', '/'))->withCookieParams([$transport->name => $value]);

        self::assertNull($transport->extract($request->withHeader('Cookie', '')));
    }

    public function testConfiguredLimitsRejectAdditionalFieldsDespiteValidParsedCredential(): void
    {
        $name = '__Host-auth_remember';
        $value = RememberMeCredential::generate()->toString();
        $wire = $name . '=' . $value;
        $transport = new RememberMeCookieTransport(
            new FrozenClock('2030-01-01', 'UTC'),
            limits: new CookieHeaderLimits(maxBytes: strlen($wire), maxPairs: 1, maxFields: 1),
        );
        $request = (new ServerRequest('GET', '/'))->withCookieParams([$name => $value]);
        $payload = $transport->extract($request->withHeader('Cookie', $wire));
        self::assertInstanceOf(RememberMePresentedCredential::class, $payload);
        self::assertSame($value, $payload->credential->toString());

        $this->expectException(InvalidPayloadException::class);
        $transport->extract($request->withHeader('Cookie', [$wire, '']));
    }

    public function testRejectsUnrepresentableExpiryBeforePublishingResponse(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $response = new Response(headers: ['Set-Cookie' => 'other=x; Path=/']);
        $this->expectException(TransportException::class);
        $transport->store(new ServerRequest('GET', '/'), $response, new RememberMeCookieGrant(
            RememberMeCredential::generate(),
            (new DateTimeImmutable('@253402300800')),
        ));
    }

    public function testRejectsUnsupportedPayload(): void
    {
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));

        $this->expectException(TransportException::class);
        $this->expectExceptionMessage('Remember-me cookie transport received an unsupported payload.');
        $transport->store(new ServerRequest('GET', '/'), new Response(), new \stdClass());
    }

    public function testLifetimeArithmeticRejectsOverflowBeforeCookieSerialization(): void
    {
        $clock = new class implements \Psr\Clock\ClockInterface {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable('@' . PHP_INT_MIN);
            }
        };
        $transport = new RememberMeCookieTransport($clock);
        $this->expectException(TransportException::class);
        $transport->store(new ServerRequest('GET', '/'), new Response(), new RememberMeCookieGrant(
            RememberMeCredential::generate(),
            new DateTimeImmutable('@1'),
        ));
    }

    public function testLifetimeArithmeticAcceptsTheLargestRepresentableMaxAge(): void
    {
        $clock = new FrozenClock(new DateTimeImmutable('@' . (PHP_INT_MIN + 2)), 'UTC');
        $transport = new RememberMeCookieTransport($clock);
        $grant = new RememberMeCookieGrant(RememberMeCredential::generate(), new DateTimeImmutable('@1'));

        $response = $transport->store(new ServerRequest('GET', '/'), new Response(), $grant);

        self::assertStringContainsString('Max-Age=' . PHP_INT_MAX, $response->getHeaderLine('Set-Cookie'));
    }
}
