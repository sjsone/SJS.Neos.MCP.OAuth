<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use GuzzleHttp\Psr7\ServerRequest;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Neos\Flow\Mvc\ActionRequest;
use Neos\Flow\Mvc\ActionResponse;
use Neos\Flow\Mvc\Exception\StopActionException;
use Neos\Flow\Mvc\Routing\UriBuilder;
use Neos\Flow\ObjectManagement\ObjectManagerInterface;
use Neos\Flow\Security\Context;
use Neos\Flow\Security\SessionDataContainer;
use Neos\Neos\Controller\LoginController;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Controller\OAuthController;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\OAuthScope;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;

final class OAuthLoginRedirectTest extends TestCase
{
    public function testLoggedOutAuthorizationReplacesTheInterceptedRequestBeforeLogin(): void
    {
        $request = $this->request();
        $securityContext = $this->createMock(Context::class);
        $securityContext->expects(self::once())->method('setInterceptedRequest')->with($request);
        $objectManager = $this->createMock(ObjectManagerInterface::class);
        $objectManager->method('get')->with(SessionDataContainer::class)->willReturn(new SessionDataContainer());
        $authorizationServer = $this->createMock(AuthorizationServer::class);
        $authorizationServer->method('validateAuthorizationRequest')->willReturn(new AuthorizationRequest());
        $service = $this->createMock(OAuthServerService::class);
        $service->method('detectServerNameFromRequest')->willReturn('mcp');
        $service->method('getSettingsForServer')->willReturn(['enableAutomaticClientRegistration' => false]);
        $service->method('getAuthorizationServer')->willReturn($authorizationServer);
        $controller = new class extends OAuthController {
            public function prepare(ActionRequest $request, Context $context, ObjectManagerInterface $manager, OAuthServerService $service): void
            {
                $this->securityContext = $context;
                $this->objectManager = $manager;
                $this->oauthServerService = $service;
                $this->initializeController($request, new ActionResponse());
            }
        };
        $controller->prepare($request, $securityContext, $objectManager, $service);

        try {
            $controller->authorizeAction();
            self::fail('Expected a login redirect.');
        } catch (StopActionException $exception) {
            self::assertSame(303, $exception->response->getStatusCode());
            self::assertSame('/neos/login', $exception->response->getHeaderLine('Location'));
        }
    }

    public function testNeosLoginRestoresOAuthArgumentsIncludingStateAndPkce(): void
    {
        $request = $this->request();
        $uri = 'https://example.test/oauth/mcp/authorize?' . \http_build_query($this->arguments());
        $uriBuilder = $this->createMock(UriBuilder::class);
        $uriBuilder->method('reset')->willReturnSelf();
        $uriBuilder->method('setFormat')->willReturnSelf();
        $uriBuilder->method('setCreateAbsoluteUri')->willReturnSelf();
        $uriBuilder->expects(self::once())->method('uriFor')
            ->with('authorize', $this->arguments(), 'OAuth', 'SJS.Neos.MCP.OAuth', null)
            ->willReturn($uri);
        $controller = new class extends LoginController {
            public function completeLogin(ActionRequest $request, UriBuilder $uriBuilder): void
            {
                $this->response = new ActionResponse();
                $this->request = $request;
                $this->uriBuilder = $uriBuilder;
                $this->onAuthenticationSuccess($request);
            }
        };

        try {
            $controller->completeLogin($request, $uriBuilder);
            self::fail('Expected a redirect back to authorization.');
        } catch (StopActionException $exception) {
            self::assertSame(303, $exception->response->getStatusCode());
            self::assertSame($uri, $exception->response->getHeaderLine('Location'));
        }
    }

    private function request(): ActionRequest
    {
        $request = $this->createMock(ActionRequest::class);
        $request->method('getHttpRequest')->willReturn(new ServerRequest('GET', 'https://example.test/oauth/mcp/authorize', ['Accept' => 'text/html']));
        $request->method('getFormat')->willReturn('html');
        $request->method('getControllerPackageKey')->willReturn('SJS.Neos.MCP.OAuth');
        $request->method('getControllerName')->willReturn('OAuth');
        $request->method('getControllerActionName')->willReturn('authorize');
        $request->method('getArguments')->willReturn($this->arguments());
        return $request;
    }

    private function arguments(): array
    {
        return [
            'response_type' => 'code',
            'client_id' => 'inspector',
            'redirect_uri' => 'http://127.0.0.1:6274/oauth/callback',
            'state' => 'original-oauth-state',
            'code_challenge' => \str_repeat('a', 43),
            'code_challenge_method' => 'S256',
            'scope' => OAuthScope::MCPAccess->value,
        ];
    }
}
