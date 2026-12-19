<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Controller;

use GuzzleHttp\Psr7\ServerRequest;
use Neos\Flow\Mvc\ActionRequest;
use Neos\Flow\Mvc\ActionResponse;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Controller\OAuthController;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;
use SJS\Neos\MCP\OAuth\Domain\Repository\ClientRepository;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;
use SJS\Neos\MCP\OAuth\Service\ScopeService;

final class OAuthRegistrationTest extends TestCase
{
    /** @dataProvider invalidMetadata */
    public function testMalformedMetadataReturnsAnOAuthErrorWithoutPersistingAClient(array $metadata, string $error): void
    {
        $repository = $this->createMock(ClientRepository::class);
        $repository->expects(self::never())->method('add');
        $response = new ActionResponse();
        $controller = $this->controller($metadata, $repository, $response);

        $body = \json_decode($controller->registerAction(), true, 512, JSON_THROW_ON_ERROR);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame($error, $body['error']);
    }

    public static function invalidMetadata(): array
    {
        return [
            'missing redirects' => [[], 'invalid_redirect_uri'],
            'scalar redirect' => [['redirect_uris' => 'https://example.test/callback'], 'invalid_redirect_uri'],
            'non-string redirect' => [['redirect_uris' => [42]], 'invalid_redirect_uri'],
            'object redirects' => [['redirect_uris' => ['callback' => 'https://example.test/callback']], 'invalid_redirect_uri'],
            'array client name' => [['redirect_uris' => ['https://example.test/callback'], 'client_name' => []], 'invalid_client_metadata'],
            'scalar grants' => [['redirect_uris' => ['https://example.test/callback'], 'grant_types' => 'authorization_code'], 'invalid_client_metadata'],
            'non-string grants' => [['redirect_uris' => ['https://example.test/callback'], 'grant_types' => [42]], 'invalid_client_metadata'],
        ];
    }

    public function testValidMetadataPersistsTheClientAndReturnsItsAdvertisedValues(): void
    {
        $repository = $this->createMock(ClientRepository::class);
        $repository->expects(self::once())->method('add')->with(self::callback(static function (Client $client): bool {
            return $client->getName() === 'Editor'
                && $client->getRedirectUris() === ['https://example.test/callback']
                && $client->getGrants() === ['authorization_code', 'refresh_token'];
        }));
        $response = new ActionResponse();
        $controller = $this->controller([
            'redirect_uris' => ['https://example.test/callback'],
            'client_name' => 'Editor',
        ], $repository, $response);

        $body = \json_decode($controller->registerAction(), true, 512, JSON_THROW_ON_ERROR);

        self::assertSame(201, $response->getStatusCode());
        self::assertSame('Editor', $body['client_name']);
        self::assertSame('mcp/access', $body['scope']);
        self::assertSame(['https://example.test/callback'], $body['redirect_uris']);
    }

    private function controller(array $metadata, ClientRepository $repository, ActionResponse $response): OAuthController
    {
        $service = $this->createMock(OAuthServerService::class);
        $service->method('detectServerNameFromRequest')->willReturn('mcp');
        $service->method('getSettingsForServer')->willReturn([
            'enableAutomaticClientRegistration' => true,
            'scopes' => ['mcp/access' => 'Account access'],
        ]);
        $request = ActionRequest::fromHttpRequest(new ServerRequest('POST', 'https://example.test/oauth/mcp/register', [], \json_encode($metadata, JSON_THROW_ON_ERROR)));
        $controller = new class extends OAuthController {
            public function prepare(ActionRequest $request, ActionResponse $response, OAuthServerService $service, ClientRepository $repository): void
            {
                $this->oauthServerService = $service;
                $this->clientRepository = $repository;
                $this->scopeService = new ScopeService();
                $this->initializeController($request, $response);
            }
        };
        $controller->prepare($request, $response, $service, $repository);
        return $controller;
    }
}
