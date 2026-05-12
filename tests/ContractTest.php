<?php

declare(strict_types=1);

namespace SOCWarden\Tests;

use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use SOCWarden\Tests\Concerns\MocksHTTPClient;

/**
 * Cross-service contract tests verifying the php-sdk payload
 * matches the ingestor's expected EventPayload schema.
 */
class ContractTest extends TestCase
{
    use MocksHTTPClient;

    /** Ingestor event type regex from ingestor/internal/model/event.go */
    private const EVENT_TYPE_REGEX = '/^[a-z][a-z0-9]{0,29}(\.[a-z][a-z0-9_]{0,29}){1,3}$/';

    /** Fields the ingestor's EventPayload struct accepts (POST /v1/events). */
    private const INGESTOR_ALLOWED_FIELDS = [
        'event', 'source', 'actor_id', 'actor_email',
        'ip', 'user_agent', 'metadata', 'timestamp', 'context',
    ];

    public function test_contract_payload_matches_ingestor_schema(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->track(
            'auth.login.success',
            actorId: 'usr_123',
            actorEmail: 'alice@example.com',
            ip: '10.0.0.1',
            userAgent: 'TestAgent/1.0',
            metadata: ['role' => 'admin'],
            timestamp: '2026-03-18T10:30:00Z',
        );

        $body = json_decode((string) $history[0]['request']->getBody(), true);

        $this->assertArrayHasKey('event', $body);
        $this->assertSame('auth.login.success', $body['event']);
        $this->assertMatchesRegularExpression(self::EVENT_TYPE_REGEX, $body['event']);

        $this->assertArrayHasKey('source', $body);
        $this->assertSame('sdk', $body['source']);

        $this->assertSame('usr_123', $body['actor_id']);
        $this->assertSame('alice@example.com', $body['actor_email']);
        $this->assertSame('10.0.0.1', $body['ip']);
        $this->assertSame('TestAgent/1.0', $body['user_agent']);
        $this->assertIsArray($body['metadata']);
        $this->assertSame('admin', $body['metadata']['role']);
        $this->assertSame('2026-03-18T10:30:00Z', $body['timestamp']);

        foreach (array_keys($body) as $key) {
            $this->assertContains(
                $key,
                self::INGESTOR_ALLOWED_FIELDS,
                "Payload contains unexpected field '{$key}' not in ingestor schema",
            );
        }
    }

    public function test_contract_minimal_payload(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->trackData('auth.logout', []);

        $body = json_decode((string) $history[0]['request']->getBody(), true);

        $this->assertSame('auth.logout', $body['event']);
        $this->assertSame('sdk', $body['source']);

        foreach (array_keys($body) as $key) {
            $this->assertContains($key, self::INGESTOR_ALLOWED_FIELDS);
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validEventTypesProvider')]
    public function test_contract_valid_event_types_match_ingestor_regex(string $event): void
    {
        $this->assertMatchesRegularExpression(self::EVENT_TYPE_REGEX, $event);
    }

    public static function validEventTypesProvider(): array
    {
        return [
            ['auth.login.success'],
            ['auth.login.failure'],
            ['auth.logout'],
            ['auth.mfa.enabled'],
            ['data.exported'],
            ['api.request.received'],
            ['page.view'],
            ['server.ssh.login.failure'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidEventTypesProvider')]
    public function test_contract_invalid_event_types_fail_ingestor_regex(string $event): void
    {
        $this->assertDoesNotMatchRegularExpression(self::EVENT_TYPE_REGEX, $event);
    }

    public static function invalidEventTypesProvider(): array
    {
        return [
            ['login'],
            ['Auth.Login'],
            ['auth login'],
            ['auth.'],
            ['.auth.login'],
        ];
    }

    public function test_contract_source_is_sdk(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', actor: 'usr_1');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('sdk', $body['source']);
    }

    public function test_contract_context_structure_when_auto_context_enabled(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history, autoContext: true);
        $client->track('auth.login.success');

        $body = json_decode((string) $history[0]['request']->getBody(), true);

        $this->assertArrayHasKey('context', $body);
        $this->assertIsArray($body['context']);
        $this->assertArrayHasKey('sdk', $body['context']);
        $this->assertSame('socwarden-php', $body['context']['sdk']['name']);
        $this->assertSame('1.0.0', $body['context']['sdk']['version']);
        $this->assertArrayHasKey('server', $body['context']);

        $this->assertContains('context', self::INGESTOR_ALLOWED_FIELDS);
    }
}
