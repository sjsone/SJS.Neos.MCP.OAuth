<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Aspect;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Aop\JoinPointInterface;
use Psr\Http\Message\ResponseInterface;
use SJS\Flow\MCP\Controller\MCPController;
use SJS\Flow\MCP\Domain\Server\ServerFactory;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;

#[Flow\Aspect]
#[Flow\Scope('singleton')]
class ResourceDiscoveryAspect
{
    #[Flow\Inject]
    protected OAuthServerService $oauthServerService;

    #[Flow\Around('method(SJS\Flow\MCP\Controller\MCPController->mcpAction())')]
    public function addAuthenticationChallenge(JoinPointInterface $joinPoint): ResponseInterface|string
    {
        $response = $joinPoint->getAdviceChain()->proceed($joinPoint);
        if (!\is_string($response) && !$response instanceof ResponseInterface) {
            throw new \UnexpectedValueException('The MCP controller must return a response or a string.');
        }
        if (!$response instanceof ResponseInterface || $response->getStatusCode() !== 401) {
            return $response;
        }

        $controller = $joinPoint->getProxy();
        if (!$controller instanceof MCPController) {
            throw new \UnexpectedValueException('The resource discovery aspect requires an MCP controller.');
        }
        $request = $controller->getControllerContext()->getRequest();
        $serverName = ServerFactory::extractServerNameFromActionRequest($request);
        if ($this->oauthServerService->getSettingsForServer($serverName) === []) {
            return $response;
        }

        $metadata = $this->oauthServerService->getProtectedResourceMetadata($request->getHttpRequest(), $serverName);
        $resource = $metadata['resource'];
        $uri = $request->getHttpRequest()->getUri();
        $metadataUrl = $uri->getScheme() . '://' . $uri->getAuthority()
            . '/.well-known/oauth-protected-resource' . \parse_url($resource, PHP_URL_PATH);
        $challenge = 'Bearer resource_metadata="' . $metadataUrl . '"';
        if ($metadata['scopes_supported'] !== []) {
            $challenge .= ', scope="' . \implode(' ', $metadata['scopes_supported']) . '"';
        }

        return $response->withHeader('WWW-Authenticate', $challenge);
    }
}
