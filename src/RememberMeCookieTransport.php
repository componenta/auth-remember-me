<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Auth\Http\CredentialCookie;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\TransportInterface;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class RememberMeCookieTransport implements TransportInterface
{
    public string $sameSite;

    private CredentialCookie $cookie;

    public function __construct(
        private ClockInterface $clock,
        public string $name = '__Host-auth_remember',
        string $sameSite = 'Lax',
        CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        $this->cookie = new CredentialCookie($this->name, $sameSite, $limits);
        $this->sameSite = $this->cookie->sameSite->value;
    }

    #[\Override]
    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?object {
        $value = $this->cookie->extract($request);
        if ($value === null) {
            return null;
        }

        try {
            return new RememberMePresentedCredential(RememberMeCredential::fromString($value));
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }
    }

    #[\Override]
    public function store(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        object $payload,
    ): ResponseInterface {
        if (!$payload instanceof RememberMeCookieGrant) {
            throw new TransportException(
                'Remember-me cookie transport received an unsupported payload.',
            );
        }

        $now = $this->clock->now()->getTimestamp();
        $expires = $payload->expiresAt->getTimestamp();
        if ($expires <= $now) {
            return $this->remove($request, $response);
        }

        // Subtraction of distant signed Unix timestamps may overflow even
        // when both operands fit in an int. Check the range before subtracting.
        if ($now < 0 && $expires > PHP_INT_MAX + $now) {
            throw new TransportException('Remember-me cookie lifetime is outside the supported range.');
        }
        $maxAge = $expires - $now;

        return $this->cookie->store($response, $payload->credential->toString(), $expires, $maxAge);
    }

    #[\Override]
    public function remove(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return $this->cookie->remove($response);
    }

}
