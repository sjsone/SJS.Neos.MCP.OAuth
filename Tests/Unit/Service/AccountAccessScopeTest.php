<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use GuzzleHttp\Psr7\ServerRequest;
use League\OAuth2\Server\ResourceServer;
use Neos\Flow\Security\Account;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\OAuthScope;
use SJS\Flow\MCP\Domain\Connection\Connection;
use SJS\Neos\MCP\Domain\Model\ConnectionData;
use SJS\Neos\MCP\Domain\Repository\ConnectionDataRepository;
use SJS\Neos\MCP\OAuth\Domain\Provider\OAuthConnectionProvider;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;

final class AccountAccessScopeTest extends TestCase
{
    public function testOAuthRequiresAccountAccessScopeAndPreservesTheAccount(): void
    {
        $account = new Account();
        $connection = new Connection('OAuth test', $account, 'token');
        foreach ([[], ['mcp/read'], ['neos/admin'], [OAuthScope::MCPAccess->value]] as $scopes) {
            $allowed = $scopes === [OAuthScope::MCPAccess->value];
            $resourceServer = $this->createMock(ResourceServer::class);
            $resourceServer->method('validateAuthenticatedRequest')->willReturn(
                (new ServerRequest('GET', ''))->withAttribute('oauth_scopes', $scopes)
            );
            $service = $this->createMock(OAuthServerService::class);
            $service->method('getResourceServer')->willReturn($resourceServer);
            $connectionData = $this->createMock(ConnectionData::class);
            $connectionData->method('createConnection')->willReturn($connection);
            $repository = $this->createMock(ConnectionDataRepository::class);
            $repository->expects($allowed ? self::once() : self::never())->method('findOneByToken')->with('token')->willReturn($connectionData);

            $provider = new OAuthConnectionProvider();
            foreach (['oauthServerService' => $service, 'connectionDataRepository' => $repository] as $property => $value) {
                (new \ReflectionProperty(OAuthConnectionProvider::class, $property))->setValue($provider, $value);
            }
            self::assertSame($allowed ? $connection : null, $provider->getConnectionByTokenAndServerName('token', 'mcp'));
        }
    }
}
