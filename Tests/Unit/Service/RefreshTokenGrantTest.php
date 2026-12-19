<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Domain\Grant\RefreshTokenGrant;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\OAuthScope;

final class RefreshTokenGrantTest extends TestCase
{
    /** @dataProvider invalidTokens */
    public function testInvalidRefreshTokensTellClientsToReauthorize(array $overrides, bool $revoked, bool $corrupt, string $hint): void
    {
        $grant = $this->grant($revoked);
        $payload = \array_replace($this->payload(), $overrides);
        $token = $corrupt ? 'not-an-encrypted-token' : $grant->encode($payload);

        try {
            $grant->validate($token);
            self::fail('An invalid refresh token was accepted.');
        } catch (OAuthServerException $exception) {
            $response = $exception->generateHttpResponse(new Response());
            $error = \json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame(400, $response->getStatusCode());
            self::assertSame('invalid_grant', $error['error']);
            self::assertSame($hint, $error['hint']);
        }
    }

    public static function invalidTokens(): array
    {
        return [
            'revoked' => [[], true, false, 'Token has been revoked'],
            'expired' => [['expire_time' => 1], false, false, 'Token has expired'],
            'wrong client' => [['client_id' => 'another-client'], false, false, 'Token is not linked to client'],
            'corrupt' => [[], false, true, 'Cannot decrypt the refresh token'],
        ];
    }

    public function testMissingRefreshTokenRemainsAnInvalidRequest(): void
    {
        try {
            $this->grant(false)->validate(null);
            self::fail('A missing refresh token was accepted.');
        } catch (OAuthServerException $exception) {
            self::assertSame('invalid_request', $exception->getErrorType());
            self::assertSame(400, $exception->getHttpStatusCode());
        }
    }

    public function testValidRefreshTokensArePreserved(): void
    {
        $grant = $this->grant(false);
        $payload = $this->payload();
        self::assertSame($payload, $grant->validate($grant->encode($payload)));
    }

    private function grant(bool $revoked): TestableRefreshTokenGrant
    {
        $repository = $this->createMock(RefreshTokenRepositoryInterface::class);
        $repository->method('isRefreshTokenRevoked')->willReturn($revoked);
        $grant = new TestableRefreshTokenGrant($repository);
        $grant->setEncryptionKey(\str_repeat('ab', 32));
        return $grant;
    }

    private function payload(): array
    {
        return [
            'client_id' => 'inspector',
            'expire_time' => \time() + 3600,
            'refresh_token_id' => 'refresh-token',
            'access_token_id' => 'access-token',
            'user_id' => 'editor',
            'scopes' => [OAuthScope::MCPAccess->value],
        ];
    }
}

class TestableRefreshTokenGrant extends RefreshTokenGrant
{
    public function encode(array $payload): string
    {
        return $this->encrypt(\json_encode($payload, JSON_THROW_ON_ERROR));
    }

    public function validate(?string $token): array
    {
        $body = $token === null ? [] : ['refresh_token' => $token];
        $request = (new ServerRequest('POST', 'https://example.test/oauth/mcp/token'))->withParsedBody($body);
        return $this->validateOldRefreshToken($request, 'inspector');
    }
}
