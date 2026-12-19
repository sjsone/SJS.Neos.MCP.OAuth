<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Controller\Backend\OAuthClientController;

use Neos\Flow\Annotations as Flow;
use Neos\Party\Domain\Model\AbstractParty;

#[Flow\Proxy(enabled: false)]
class PartyEntry
{
    public function __construct(
        public readonly ?AbstractParty $party,
        public int $clientCount,
        public int $activeTokenCount,
        public int $totalTokenCount,
    ) {
    }

    public static function create(
        ?AbstractParty $party,
        int $clientCount,
        int $activeTokenCount,
        int $totalTokenCount
    ): self {
        return new self($party, $clientCount, $activeTokenCount, $totalTokenCount);
    }
}
