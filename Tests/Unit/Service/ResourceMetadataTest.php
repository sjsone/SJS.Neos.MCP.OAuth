<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use GuzzleHttp\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;
use SJS\Neos\MCP\OAuth\Domain\Repository\League;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\LeagueClient;

final class ResourceMetadataTest extends TestCase
{
    public function testAuthorizationWithoutScopeUsesTheConfiguredDefaults(): void
    {
        $service = new class extends OAuthServerService {
            public function getSettingsForServer(string $serverName): array
            {
                return [
                    'encryptionKey' => \str_repeat('ab', 32),
                    'scopes' => ['mcp/read' => 'Read', 'mcp/write' => 'Write'],
                    'defaultScopes' => ['mcp/read'],
                ];
            }
        };
        $client = new Client();
        $client->setClientId('inspector');
        $client->setRedirectUris(['http://127.0.0.1:6276/oauth/callback']);
        $clientRepository = $this->createMock(League\ClientRepository::class);
        $clientRepository->method('getClientEntity')->willReturn(new LeagueClient($client));
        foreach ([
            'clientRepository' => $clientRepository,
            'accessTokenRepository' => $this->createMock(League\AccessTokenRepository::class),
            'authCodeRepository' => $this->createMock(League\AuthCodeRepository::class),
            'refreshTokenRepository' => $this->createMock(League\RefreshTokenRepository::class),
        ] as $property => $value) {
            (new \ReflectionProperty(OAuthServerService::class, $property))->setValue($service, $value);
        }

        $request = (new ServerRequest('GET', 'https://example.test/oauth/mcp/authorize'))->withQueryParams([
            'response_type' => 'code',
            'client_id' => 'inspector',
            'redirect_uri' => 'http://127.0.0.1:6276/oauth/callback',
            'code_challenge' => \str_repeat('a', 43),
            'code_challenge_method' => 'S256',
        ]);
        $authorization = $service->getAuthorizationServer()->validateAuthorizationRequest($request);
        self::assertSame(['mcp/read'], \array_map(fn($scope) => $scope->getIdentifier(), $authorization->getScopes()));
    }

    public function testDiscoveryPreservesThePortAndAdvertisesTheDefaultScopes(): void
    {
        $service = new class extends OAuthServerService {
            public function getSettingsForServer(string $serverName): array
            {
                return [
                    'scopes' => ['mcp/read' => 'Read', 'neos/admin' => 'Admin'],
                    'defaultScopes' => ['mcp/read'],
                ];
            }
        };

        $metadata = $service->getProtectedResourceMetadata(new ServerRequest('GET', 'https://localhost:8443/mcp?test=1'), 'mcp');
        self::assertSame('https://localhost:8443/mcp', $metadata['resource']);
        self::assertSame(['https://localhost:8443'], $metadata['authorization_servers']);
        self::assertSame(['mcp/read'], $metadata['scopes_supported']);
        self::assertSame(['header'], $metadata['bearer_methods_supported']);
    }
}
