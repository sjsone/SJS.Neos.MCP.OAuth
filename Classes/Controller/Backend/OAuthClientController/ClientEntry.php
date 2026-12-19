<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Controller\Backend\OAuthClientController;

use Neos\Flow\Annotations as Flow;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;

#[Flow\Proxy(enabled: false)]
class ClientEntry
{
    public function __construct(
        public readonly Client $client,
        public int $activeTokenCount,
        public int $totalTokenCount,
    ) {
    }

    public static function create(
        Client $client,
        int $activeTokenCount,
        int $totalTokenCount
    ): self {
        return new self($client, $activeTokenCount, $totalTokenCount);
    }
}
