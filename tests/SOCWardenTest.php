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

    // Backoff state is in-memory; no setUp/tearDown temp-file cleanup needed.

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

    #[\PHPUnit\Framework\Attributes\DataProvider('sanitizeQueryStringProvider')]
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

    // -------------------------------------------------------------------------
    //  Security: __debugInfo hides API key
    // -------------------------------------------------------------------------

    public function test_debug_info_redacts_api_key(): void
    {
        $client = $this->makeClient([]);
        $info   = $client->__debugInfo();

        $this->assertSame('***REDACTED***', $info['apiKey']);
        $this->assertArrayHasKey('endpoint', $info);
        $this->assertArrayHasKey('timeout', $info);
    }

    // -------------------------------------------------------------------------
    //  Security: email validation
    // -------------------------------------------------------------------------

    public function test_invalid_actor_email_is_stripped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', actorEmail: 'not-an-email');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('actor_email', $body);
    }

    public function test_valid_actor_email_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', actorEmail: 'alice@example.com');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('alice@example.com', $body['actor_email']);
    }

    // -------------------------------------------------------------------------
    //  Security: timestamp validation
    // -------------------------------------------------------------------------

    public function test_invalid_timestamp_string_is_stripped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', timestamp: 'not-a-date');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('timestamp', $body);
    }

    public function test_valid_timestamp_string_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);
        $client->track('auth.login.success', timestamp: '2026-03-18T10:30:00Z');

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('2026-03-18T10:30:00Z', $body['timestamp']);
    }

    // -------------------------------------------------------------------------
    //  Security: endpoint URL validation
    // -------------------------------------------------------------------------

    public function test_invalid_endpoint_url_throws(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SOCWarden(apiKey: 'sk_test', endpoint: 'not-a-url');
    }

    public function test_endpoint_rejects_non_http_scheme(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        // ftp:// is a valid URL but not http/https — must be rejected
        new SOCWarden(apiKey: 'sk_test', endpoint: 'ftp://ingest.example.com');
    }

    // -------------------------------------------------------------------------
    //  Security: SSRF — private/reserved IP endpoint rejection
    // -------------------------------------------------------------------------

    #[\PHPUnit\Framework\Attributes\DataProvider('privateEndpointProvider')]
    public function test_endpoint_rejects_private_and_reserved_ips(string $endpoint): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/private or reserved IP/');
        // Ensure the escape-hatch env var is NOT set so the SSRF guard is active.
        putenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=');
        new SOCWarden(apiKey: 'sk_test', endpoint: $endpoint);
    }

    public static function privateEndpointProvider(): array
    {
        return [
            'loopback IPv4'      => ['https://127.0.0.1/v1/events'],
            'loopback localhost' => ['https://localhost'],
            'link-local IMDS'   => ['https://169.254.169.254'],
            'RFC-1918 10/8'     => ['https://10.0.0.1'],
            'RFC-1918 172.16/12' => ['https://172.16.0.1'],
            'RFC-1918 192.168/16' => ['https://192.168.1.1'],
            'unspecified 0.0.0.0' => ['https://0.0.0.0'],
        ];
    }

    public function test_endpoint_allows_private_ip_when_env_var_set(): void
    {
        // When SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=1 the SSRF guard is bypassed (test environments).
        putenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=1');
        try {
            $client = new SOCWarden(apiKey: 'sk_test', endpoint: 'https://127.0.0.1');
            $this->assertInstanceOf(SOCWarden::class, $client);
        } finally {
            putenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=');
        }
    }

    // -------------------------------------------------------------------------
    //  Security: Retry-After clamped to BACKOFF_DURATION maximum
    // -------------------------------------------------------------------------

    public function test_retry_after_is_clamped_to_max_backoff(): void
    {
        // A compromised server returns an absurdly large Retry-After value.
        // The SDK must clamp it so the backoff window is never longer than BACKOFF_DURATION.
        $history = [];
        $client  = $this->makeClient(
            [new Response(429, ['Retry-After' => '999999999'], '')],
            $history,
        );

        $client->track('auth.login.success');

        // Only 1 request should have been made (the initial one that got 429)
        $this->assertCount(1, $history);

        $ref          = new \ReflectionClass(SOCWarden::class);
        $backoffUntil = $ref->getProperty('backoffUntil');
        $backoffUntil->setAccessible(true);

        $maxBackoff    = $ref->getConstant('BACKOFF_DURATION');
        $backoffValue  = $backoffUntil->getValue($client);

        // backoffUntil should be at most now + BACKOFF_DURATION (3600s)
        $this->assertLessThanOrEqual(time() + $maxBackoff + 1, $backoffValue);
        $this->assertGreaterThan(time(), $backoffValue);
    }

    // -------------------------------------------------------------------------
    //  Security: EventBuilder validation parity with track()
    // -------------------------------------------------------------------------

    public function test_event_builder_invalid_email_is_dropped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->actorEmail('not-an-email')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('actor_email', $body);
    }

    public function test_event_builder_actor_with_invalid_email_is_dropped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->actor('usr_1', 'bad-email')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('usr_1', $body['actor_id']);
        $this->assertArrayNotHasKey('actor_email', $body);
    }

    public function test_event_builder_valid_email_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->actorEmail('alice@example.com')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('alice@example.com', $body['actor_email']);
    }

    public function test_event_builder_invalid_ip_is_dropped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->ip('not-an-ip')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('ip', $body);
    }

    public function test_event_builder_valid_ip_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->ip('10.0.0.5')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('10.0.0.5', $body['ip']);
    }

    public function test_event_builder_invalid_timestamp_is_dropped(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->timestamp('not-a-date')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertArrayNotHasKey('timestamp', $body);
    }

    public function test_event_builder_valid_timestamp_is_kept(): void
    {
        $history = [];
        $client  = $this->makeClient([new Response(202)], $history);

        $client->event('auth.login.success')
            ->timestamp('2026-03-18T10:30:00Z')
            ->send();

        $body = json_decode((string) $history[0]['request']->getBody(), true);
        $this->assertSame('2026-03-18T10:30:00Z', $body['timestamp']);
    }
}
