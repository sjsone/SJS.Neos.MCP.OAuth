<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\Grant;

use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant as LeagueRefreshTokenGrant;
use Neos\Flow\Annotations as Flow;
use Psr\Http\Message\ServerRequestInterface;

#[Flow\Proxy(false)]
class RefreshTokenGrant extends LeagueRefreshTokenGrant
{
    /** @return array<mixed> */
    protected function validateOldRefreshToken(ServerRequestInterface $request, $clientId): array
    {
        try {
            return parent::validateOldRefreshToken($request, $clientId);
        } catch (OAuthServerException $exception) {
            // League 8.x labels invalid refresh tokens as invalid_request (HTTP 401).
            // RFC 6749 requires invalid_grant (HTTP 400), which lets clients reauthorize.
            if ($exception->getCode() === OAuthServerException::invalidRefreshToken()->getCode()) {
                throw OAuthServerException::invalidGrant($exception->getHint() ?? '');
            }

            throw $exception;
        }
    }
}
