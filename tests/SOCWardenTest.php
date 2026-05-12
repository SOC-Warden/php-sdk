<?php

declare(strict_types=1);

namespace SOCWarden\Tests;

use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use SOCWarden\SOCWarden;
use SOCWarden\Tests\Concerns\MocksHTTPClient;

class SOCWardenTest extends TestCase
{
    use MocksHTTPClient;

    protected function setUp(): void
    {
        parent::setUp();
        // Clear any leftover backoff state from previous test runs
        foreach (glob(sys_get_temp_dir() . '/socwarden_*') as $file) {
            @unlink($file);
        }
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        foreach (glob(sys_get_temp_dir() . '/socwarden_*') as $file) {
            @unlink($file);
        }
    }

    public function test_track_builds_correct_payload(): void
    {
        $history  = [];
        $client   = $this->makeClient([new Response(202, [], '{"status":"accepted"}')], $history);

        $client->track(
            'auth.login.success',
            actorId: 'usr_123',
            actorEmail: 'alice@example.com',
            ip: '10.0.0.1',
            userAgent: 'TestAgent/1.0',
            metadata: ['role' => 'admin'],
            timestamp: '2026-03-18T10:30:00Z',
        );

        $this->assertCount(1, $history);
        $body = json_decode((string) $history[0]['request']->getBody(), true);

        $this->assertSame('auth.login.success', $body['event']);
        $this->assertSame('sdk', $body['source']);
        $this->assertSame('usr_123', $body['actor_id']);
        $this->assertSame('alice@example.com', $body['actor_email']);
        $this->assertSame('10.0.0.1', $body['ip']);
        $this->assertSame('TestAgent/1.0', $body['user_agent']);
        $this->assertSame('admin', $body['metadata']['role']);
        $this->assertSame('2026-03-18T10:30:00Z', $body['timestamp']);
    }

    public function test_track_actor_string_sets_actor_id(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->track('auth.login.success', actor: 'usr_999');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('usr_999', $body['actor_id']);
        $this->assertArrayNotHasKey('actor_email', $body);
    }

    public function test_track_data_passes_raw_array(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->trackData('data.exported', [
            'actor_id'  => 'usr_42',
            'metadata'  => ['format' => 'csv'],
        ]);

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('data.exported', $body['event']);
        $this->assertSame('usr_42', $body['actor_id']);
        $this->assertSame('csv', $body['metadata']['format']);
    }

    public function test_event_builder_fluent_chain(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('data.exported')
            ->actor('usr_123', 'alice@example.com')
            ->resource('Order', 42)
            ->meta('format', 'csv')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('data.exported', $body['event']);
        $this->assertSame('usr_123', $body['actor_id']);
        $this->assertSame('alice@example.com', $body['actor_email']);
        $this->assertSame('Order', $body['metadata']['resource_type']);
        $this->assertSame('42', $body['metadata']['resource_id']);
        $this->assertSame('csv', $body['metadata']['format']);
    }

    public function test_event_builder_to_array(): void
    {
        $client  = $this->makeClient([]);
        $builder = $client->event('api.request.received')
            ->actor('usr_1')
            ->meta('status', 200);

        $arr = $builder->toArray();
        $this->assertSame('api.request.received', $arr['event']);
        $this->assertSame('usr_1', $arr['actor_id']);
        $this->assertSame(200, $arr['metadata']['status']);
    }

    public function test_auth_bearer_header_is_sent(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.logout');

        $authHeader = $history[0]['request']->getHeaderLine('Authorization');
        $this->assertSame('Bearer sk_test_abc123', $authHeader);
    }

    public function test_429_sets_backoff_and_sends_probe_on_next_call(): void
    {
        $history = [];
        $client  = $this->makeClient(
            [
                new Response(429, ['Retry-After' => '3600'], ''),
                new Response(429, ['Retry-After' => '3600'], ''),
                new Response(202, [], '{"status":"accepted"}'),
            ],
            $history,
        );

        $client->track('auth.login.success'); // triggers 429 + backoff
        $client->track('auth.login.success'); // probe: lastProbe=0 so time()-0 >= PROBE_INTERVAL, sends probe (429 again)
        $client->track('auth.login.success'); // skipped: probe was sent < PROBE_INTERVAL ago

        // 2 real HTTP requests: initial (429) + probe (429); third is dropped (probe sent recently)
        $this->assertCount(2, $history);
    }

    /**
     * @dataProvider sanitizeQueryStringProvider
     */
    public function test_sanitize_query_string(string $input, string $expected): void
    {
        $ref    = new \ReflectionClass(SOCWarden::class);
        $method = $ref->getMethod('sanitizeQueryString');
        $method->setAccessible(true);

        $client = $this->makeClient([]);
        $result = $method->invoke($client, $input);

        $this->assertSame($expected, $result);
    }

    public static function sanitizeQueryStringProvider(): array
    {
        return [
            'redacts token'    => ['token=abc123&name=test',          'token=[REDACTED]&name=test'],
            'redacts password' => ['user=admin&password=secret123',   'user=admin&password=[REDACTED]'],
            'redacts api_key'  => ['api_key=xyz&page=2',              'api_key=[REDACTED]&page=2'],
            'redacts secret'   => ['client_secret=foo&redirect=bar',  'client_secret=[REDACTED]&redirect=bar'],
            'redacts auth'     => ['auth_code=abc&state=xyz',         'auth_code=[REDACTED]&state=xyz'],
            'redacts session'  => ['session_id=s123&tab=home',        'session_id=[REDACTED]&tab=home'],
            'redacts csrf'     => ['csrf_token=ct1&action=save',      'csrf_token=[REDACTED]&action=save'],
            'safe params'      => ['page=1&limit=20&sort=name',       'page=1&limit=20&sort=name'],
            'empty string'     => ['',                                ''],
            'no value'         => ['tokenonly&name=test',             'tokenonly=[REDACTED]&name=test'],
        ];
    }

    public function test_context_has_sdk_and_server_blocks(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history, autoContext: true);
        $client->track('auth.login.success');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayHasKey('context', $body);
        $this->assertArrayHasKey('sdk', $body['context']);
        $this->assertSame('socwarden-php', $body['context']['sdk']['name']);
        $this->assertSame('1.0.0', $body['context']['sdk']['version']);
        $this->assertArrayHasKey('server', $body['context']);
        $this->assertArrayHasKey('hostname', $body['context']['server']);
        $this->assertStringStartsWith('PHP ', $body['context']['server']['runtime']);
    }

    public function test_timestamp_datetime_interface_is_formatted(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $dt = new \DateTimeImmutable('2026-03-18T10:30:00+00:00');
        $client->track('auth.login.success', timestamp: $dt);

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/', $body['timestamp']);
    }

    public function test_resource_stored_in_metadata(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('data.exported', resource: 'Report', resourceId: 7);

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('Report', $body['metadata']['resource_type']);
        $this->assertSame('7', $body['metadata']['resource_id']);
    }

    public function test_invalid_ip_is_stripped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', ip: 'not-an-ip');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('ip', $body);
    }

    public function test_valid_ip_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', ip: '10.0.0.1');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('10.0.0.1', $body['ip']);
    }
}
