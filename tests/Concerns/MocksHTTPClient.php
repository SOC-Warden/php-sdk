<?php

declare(strict_types=1);

namespace SOCWarden\Tests\Concerns;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use SOCWarden\SOCWarden;

trait MocksHTTPClient
{
    protected function makeClient(array $responses, array &$history = [], bool $autoContext = false): SOCWarden
    {
        $mock    = new MockHandler($responses);
        $handler = HandlerStack::create($mock);
        $handler->push(Middleware::history($history));

        $http = new Client([
            'base_uri' => 'https://ingest.test',
            'handler'  => $handler,
            'headers'  => [
                'Authorization' => 'Bearer sk_test_abc123',
                'Content-Type'  => 'application/json',
                'Accept'        => 'application/json',
            ],
        ]);

        // ingest.test resolves to 127.0.0.1 in most environments. Allow private
        // endpoint resolution in tests via the escape-hatch env var so that the
        // SSRF check does not reject the test base URL.
        putenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=1');

        $client = new SOCWarden(
            apiKey: 'sk_test_abc123',
            endpoint: 'https://ingest.test',
            autoContext: $autoContext,
            httpClient: $http,
        );

        putenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=');

        return $client;
    }
}
