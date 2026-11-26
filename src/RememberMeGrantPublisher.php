<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\CredentialTransportState;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class RememberMeGrantPublisher
{
    public function __construct(
        private RememberMeManagerInterface $remember,
        private RememberMeCookieTransport $transport,
    ) {}

    /** An existing transport state owns deferred publication and compensation. */
    public function publish(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        RememberMeGrant $grant,
    ): ResponseInterface {
        try {
            $state = $request->getAttribute(CredentialTransportState::class);

            if (!$state instanceof CredentialTransportState) {
                return CredentialResponseHeaders::apply(
                    $this->transport->store(
                        $request,
                        $response,
                        new RememberMeCookieGrant(
                            $grant->credential,
                            $grant->expiresAt,
                        ),
                    ),
                );
            }
        } catch (\Throwable $exception) {
            $this->remember->revokeCredential($grant->credential);
            throw $exception;
        }

        // An already cleared state runs this callback synchronously. Ownership
        // is transferred here, so a failing callback must not be retried above.
        $state->onDiscard(function () use ($grant): void {
            $this->remember->revokeCredential($grant->credential);
        });
        $state->queue($this->transport, new RememberMeCookieGrant(
            $grant->credential,
            $grant->expiresAt,
        ));

        return $response;
    }
}
