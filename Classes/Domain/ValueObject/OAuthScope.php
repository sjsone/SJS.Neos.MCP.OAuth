<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\ValueObject;

use Neos\Flow\Annotations as Flow;

#[Flow\Proxy(false)]
enum OAuthScope: string
{
    case MCPAccess = 'mcp/access';
}
