<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Controller\Backend;

use Neos\Flow\Persistence\PersistenceManagerInterface;
use Neos\Flow\Persistence\QueryResultInterface;
use Neos\Fusion\View\FusionView;
use Neos\Neos\Domain\Model\User;
use Neos\Neos\Domain\Service\UserService;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Controller\Backend\OAuthClientController;
use SJS\Neos\MCP\OAuth\Controller\Backend\OAuthClientController\ClientEntry;
use SJS\Neos\MCP\OAuth\Controller\Backend\OAuthClientController\PartyEntry;
use SJS\Neos\MCP\OAuth\Controller\Backend\UserOAuthClientController;
use SJS\Neos\MCP\OAuth\Domain\Model\AccessToken;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;
use SJS\Neos\MCP\OAuth\Domain\Repository\AccessTokenRepository;
use SJS\Neos\MCP\OAuth\Domain\Repository\ClientRepository;

final class OAuthClientListingTest extends TestCase
{
    /** @dataProvider listingModes */
    public function testListingsPreserveClientsAndDistinguishActiveFromTotalTokens(string $mode): void
    {
        $party = $mode === 'unassociated' ? null : new User();
        $client = new Client();
        $client->setParty($party);
        $clients = $this->createMock(ClientRepository::class);
        $clients->method('findByParty')->willReturn($this->queryResult([$client]));
        $clients->method('findAllClients')->willReturn($this->queryResult([$client]));
        $tokens = $this->createMock(AccessTokenRepository::class);
        $tokens->method('findByClient')->with($client)->willReturn($this->queryResult([
            $this->token(false, false),
            $this->token(true, false),
            $this->token(false, true),
        ]));
        $assigned = [];
        $view = $this->createMock(FusionView::class);
        $view->method('assign')->willReturnCallback(static function (string $name, $value) use (&$assigned, $view) {
            $assigned[$name] = $value;
            return $view;
        });
        $controller = $mode === 'user' ? new UserOAuthClientController() : new OAuthClientController();
        foreach (['clientRepository' => $clients, 'accessTokenRepository' => $tokens, 'view' => $view] as $property => $value) {
            (new \ReflectionProperty($controller, $property))->setValue($controller, $value);
        }

        if ($mode === 'user') {
            $userService = $this->createMock(UserService::class);
            $userService->method('getCurrentUser')->willReturn($party);
            (new \ReflectionProperty($controller, 'userService'))->setValue($controller, $userService);
            $controller->indexAction();
        } elseif ($mode === 'party') {
            $controller->partyAction($party);
            self::assertSame($party, $assigned['party']);
        } else {
            $persistenceManager = $this->createMock(PersistenceManagerInterface::class);
            $persistenceManager->method('getIdentifierByObject')->willReturn('party-id');
            (new \ReflectionProperty($controller, 'persistenceManager'))->setValue($controller, $persistenceManager);
            $controller->indexAction();
        }

        $entries = $assigned[$mode === 'party' || $mode === 'user' ? 'clients' : 'parties'];
        self::assertCount(1, $entries);
        $entry = $entries[0];
        if ($mode === 'party' || $mode === 'user') {
            self::assertInstanceOf(ClientEntry::class, $entry);
            self::assertSame($client, $entry->client);
        } else {
            self::assertInstanceOf(PartyEntry::class, $entry);
            self::assertSame($party, $entry->party);
            self::assertSame(1, $entry->clientCount);
        }
        self::assertSame(1, $entry->activeTokenCount);
        self::assertSame(3, $entry->totalTokenCount);
    }

    public static function listingModes(): array
    {
        return [
            'party clients' => ['party'],
            'current user clients' => ['user'],
            'associated clients summary' => ['summary'],
            'unassociated clients summary' => ['unassociated'],
        ];
    }

    private function token(bool $revoked, bool $expired): AccessToken
    {
        $token = new AccessToken();
        $token->setRevoked($revoked);
        $token->setExpiryDateTime(new \DateTime($expired ? '-1 hour' : '+1 hour'));
        return $token;
    }

    private function queryResult(array $items): QueryResultInterface
    {
        $iterator = new \ArrayIterator($items);
        $result = $this->createMock(QueryResultInterface::class);
        foreach (['rewind', 'valid', 'current', 'key', 'next'] as $method) {
            $result->method($method)->willReturnCallback([$iterator, $method]);
        }
        return $result;
    }
}
