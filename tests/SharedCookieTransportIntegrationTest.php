<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\RememberMe\RememberMeCookieGrant;
use Componenta\Auth\RememberMe\RememberMeCookieTransport;
use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Auth\RememberMe\RememberMePresentedCredential;
use Componenta\Auth\Session\Http\PreAuthenticationCookieTransport;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\Http\SessionCredentialPayload;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Clock\FrozenClock;
use DateTimeImmutable;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

final class SharedCookieTransportIntegrationTest extends TestCase
{
    public function testPublishingAndClearingOneCredentialPreservesTheOtherCredentialsAndFields(): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $sessions = new SessionCookieTransport();
        $pre = new PreAuthenticationCookieTransport();
        $remember = new RememberMeCookieTransport($clock);
        $sessionCredential = SessionCredential::fromBytes(str_repeat("\0", 32));
        $preCredential = PreAuthenticationCredential::fromBytes(str_repeat("\0", 32));
        $rememberCredential = RememberMeCredential::fromString(str_repeat('A', 22) . '.' . str_repeat('A', 43));
        $request = new ServerRequest('GET', 'https://example.test/');
        $other = 'other=x; Path=/; Extension=keep';
        $original = new Response(204, ['Set-Cookie' => [$other]]);

        $response = $sessions->store($request, $original, new SessionCredentialPayload($sessionCredential));
        $response = $pre->store($response, $preCredential);
        $response = $remember->store($request, $response, new RememberMeCookieGrant(
            $rememberCredential,
            new DateTimeImmutable('2030-01-01T00:10:00Z'),
        ));

        $sessionField = '__Host-auth_session=' . str_repeat('A', 43) . '; Path=/; SameSite=Lax; Secure; HttpOnly';
        $preField = '__Host-auth_pre=' . str_repeat('A', 43) . '; Path=/; SameSite=Lax; Secure; HttpOnly';
        $rememberField = '__Host-auth_remember=' . str_repeat('A', 22) . '.' . str_repeat('A', 43)
            . '; Path=/; SameSite=Lax; Secure; HttpOnly; Expires=Tue, 01 Jan 2030 00:10:00 GMT; Max-Age=600';
        self::assertSame([$other, $sessionField, $preField, $rememberField], $response->getHeader('Set-Cookie'));
        self::assertSame([$other], $original->getHeader('Set-Cookie'));
        self::assertSame(204, $response->getStatusCode());

        $cleared = $pre->remove($response);
        self::assertSame([
            $other,
            $sessionField,
            $rememberField,
            '__Host-auth_pre=; Path=/; SameSite=Lax; Secure; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
        ], $cleared->getHeader('Set-Cookie'));
        self::assertSame([$other, $sessionField, $preField, $rememberField], $response->getHeader('Set-Cookie'));
    }

    public function testAllThreeTransportsReadSeparateFieldsWithoutTrustingStaleParameters(): void
    {
        $sessions = new SessionCookieTransport();
        $pre = new PreAuthenticationCookieTransport();
        $remember = new RememberMeCookieTransport(new FrozenClock('2030-01-01', 'UTC'));
        $sessionValue = str_repeat('A', 43);
        $preValue = str_repeat('B', 42) . 'A';
        $rememberValue = str_repeat('A', 22) . '.' . str_repeat('A', 43);
        $request = (new ServerRequest('GET', 'https://example.test/'))
            ->withCookieParams([
                '__Host-auth_session' => 'stale',
                '__Host-auth_pre' => 'stale',
                '__Host-auth_remember' => 'stale',
            ])
            ->withHeader('Cookie', [
                '__Host-auth_session=' . $sessionValue,
                '__Host-auth_pre=' . $preValue . '; other=x',
                '__Host-auth_remember=' . str_replace('.', '%2E', $rememberValue),
            ]);

        $sessionPayload = $sessions->extract($request);
        $rememberPayload = $remember->extract($request);
        self::assertInstanceOf(SessionCredentialPayload::class, $sessionPayload);
        self::assertSame($sessionValue, $sessionPayload->credential->toString());
        self::assertSame($preValue, $pre->extract($request)?->toString());
        self::assertInstanceOf(RememberMePresentedCredential::class, $rememberPayload);
        self::assertSame($rememberValue, $rememberPayload->credential->toString());

        $empty = $request->withHeader('Cookie', '');
        self::assertNull($sessions->extract($empty));
        self::assertNull($pre->extract($empty));
        self::assertNull($remember->extract($empty));

        $ambiguous = $request->withAddedHeader('Cookie', '__Host-auth_session=' . $sessionValue);
        self::assertSame($preValue, $pre->extract($ambiguous)?->toString());
        $this->expectException(InvalidPayloadException::class);
        $sessions->extract($ambiguous);
    }
}
