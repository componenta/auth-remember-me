<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\TransportInterface;
use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Componenta\Http\Cookie\Psr7\ResponseCookies;
use Componenta\Http\Cookie\Psr7\ServerRequestCookies;
use Componenta\Http\Cookie\SameSite;
use Psr\Clock\ClockInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class RememberMeCookieTransport implements TransportInterface
{
    public string $sameSite;

    private CookieDefinition $definition;

    public function __construct(
        private ClockInterface $clock,
        public string $name = '__Host-auth_remember',
        string $sameSite = 'Lax',
        private CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        if (!str_starts_with($this->name, '__Host-')) {
            throw new \InvalidArgumentException('Remember-me cookie must use a __Host- name.');
        }

        $policy = SameSite::fromString($sameSite);
        $this->definition = new CookieDefinition($this->name, sameSite: $policy);
        $this->sameSite = $policy->value;
    }

    #[\Override]
    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?object {
        try {
            $value = ServerRequestCookies::get($request, $this->name, $this->limits);
            if ($value === null) {
                return null;
            }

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

        try {
            $cookie = $this->definition->create($payload->credential->toString(), $expires, $maxAge);
        } catch (\InvalidArgumentException) {
            throw new TransportException('Invalid remember-me cookie lifetime or value.');
        }

        return $this->replaceCookie($response, $cookie);
    }

    #[\Override]
    public function remove(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return $this->replaceCookie($response, $this->definition->expire());
    }

    private function replaceCookie(
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        Cookie $cookie,
    ): ResponseInterface {
        try {
            return ResponseCookies::setExclusive($response, $cookie);
        } catch (\InvalidArgumentException) {
            throw new TransportException('Conflicting or malformed response cookie fields.');
        }
    }
}
