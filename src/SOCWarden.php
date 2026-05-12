<?php

declare(strict_types=1);

namespace SOCWarden;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\RequestException;
use Psr\Http\Message\ServerRequestInterface;

class SOCWarden
{
    private const SDK_NAME = 'socwarden-php';

    private const SDK_VERSION = '1.0.0';

    private const BACKOFF_DURATION = 3600; // 1 hour

    private const PROBE_INTERVAL = 300; // 5 min probe retry

    private Client $http;

    private ?ServerRequestInterface $request = null;

    // D6 FIX: Backoff state stored in-memory instead of shared temp files.
    // md5-based temp file names were brute-forceable on shared hosting, and a
    // fake backoff file could permanently suppress event sending.
    private int $backoffUntil = 0;

    private int $lastProbe = 0;

    /**
     * @param  string  $apiKey        Your SOCWarden API key
     * @param  string  $endpoint      SOCWarden ingestor base URL (e.g. https://ingest.socwarden.com)
     * @param  int     $timeout       HTTP timeout in seconds
     * @param  bool    $autoContext   Automatically collect server/request context
     * @param  ?Client $httpClient    Optional pre-configured HTTP client (for testing)
     */
    public function __construct(
        private string $apiKey,
        private string $endpoint,
        private int $timeout = 5,
        private bool $autoContext = true,
        ?Client $httpClient = null,
    ) {
        // D2 FIX: Enforce HTTPS to prevent API key transmission in cleartext.
        if (str_starts_with(rtrim($this->endpoint, '/'), 'http://')) {
            $env = getenv('APP_ENV') ?: getenv('SOCWARDEN_ENV') ?: '';
            if (strtolower($env) === 'production') {
                throw new \InvalidArgumentException(
                    '[SOCWarden] Endpoint must use HTTPS in production. API keys must not be transmitted in cleartext.'
                );
            }
            error_log('[SOCWarden] WARNING: Endpoint is using HTTP. API keys will be transmitted in cleartext.');
        }

        $this->http = $httpClient ?? new Client([
            'base_uri' => rtrim($this->endpoint, '/'),
            'timeout'  => $this->timeout,
            'headers'  => [
                'Authorization' => 'Bearer ' . $this->apiKey,
                'Content-Type'  => 'application/json',
                'Accept'        => 'application/json',
            ],
        ]);
    }

    /**
     * Start building an event with the fluent API.
     *
     *   $soc->event('data.exported')
     *       ->actor('usr_123', 'john@example.com')
     *       ->resource('Order', 42)
     *       ->meta('format', 'csv')
     *       ->send();
     */
    public function event(string $name): EventBuilder
    {
        return new EventBuilder($name, $this);
    }

    /**
     * Track a security event using named arguments.
     *
     *   $soc->track('auth.login.success', actor: 'usr_123');
     *   $soc->track('auth.login.failure', actorEmail: 'john@example.com');
     *   $soc->track('data.exported', actorId: 'usr_123', metadata: ['format' => 'csv'], resource: 'Report', resourceId: 7);
     */
    public function track(
        string $event,
        ?string $actor = null,
        ?string $actorId = null,
        ?string $actorEmail = null,
        ?string $ip = null,
        ?string $userAgent = null,
        ?array $metadata = null,
        \DateTimeInterface|string|null $timestamp = null,
        ?string $resource = null,
        string|int|null $resourceId = null,
    ): void {
        $data = $this->resolveNamedArgs(
            $actor, $actorId, $actorEmail, $ip, $userAgent,
            $metadata, $timestamp, $resource, $resourceId,
        );
        $this->dispatch($event, $data);
    }

    /**
     * Track a security event using a raw data array.
     *
     *   $soc->trackData('auth.login.success', [
     *       'actor_id'    => 'usr_123',
     *       'actor_email' => 'john@example.com',
     *       'metadata'    => ['role' => 'admin'],
     *   ]);
     */
    public function trackData(string $event, array $data = []): void
    {
        $this->dispatch($event, $data);
    }

    /**
     * Set the current PSR-7 ServerRequest for automatic context extraction.
     * Called by the PSR-15 middleware or manually before tracking events.
     */
    public function setRequest(ServerRequestInterface $request): void
    {
        $this->request = $request;
    }

    /**
     * Get the currently set PSR-7 request, if any.
     */
    public function getRequest(): ?ServerRequestInterface
    {
        return $this->request;
    }

    // -------------------------------------------------------------------------
    //  Internal
    // -------------------------------------------------------------------------

    private function resolveNamedArgs(
        ?string $actor,
        ?string $actorId,
        ?string $actorEmail,
        ?string $ip,
        ?string $userAgent,
        ?array $metadata,
        \DateTimeInterface|string|null $timestamp,
        ?string $resource,
        string|int|null $resourceId,
    ): array {
        $data = [];

        // Actor string is treated as actor_id
        if ($actor !== null) {
            $data['actor_id'] = $actor;
        }

        // Explicit scalars override
        if ($actorId !== null) {
            $data['actor_id'] = $actorId;
        }
        if ($actorEmail !== null) {
            $data['actor_email'] = $actorEmail;
        }
        if ($ip !== null && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $data['ip'] = $ip;
        }
        if ($userAgent !== null) {
            $data['user_agent'] = $userAgent;
        }
        if ($metadata !== null) {
            $data['metadata'] = $metadata;
        }
        if ($timestamp !== null) {
            $data['timestamp'] = $timestamp instanceof \DateTimeInterface
                ? $timestamp->format('c')
                : $timestamp;
        }

        // Resource
        if ($resource !== null) {
            $data['metadata'] ??= [];
            $data['metadata']['resource_type'] = $resource;
            if ($resourceId !== null) {
                $data['metadata']['resource_id'] = (string) $resourceId;
            }
        }

        return array_filter($data, fn ($v) => $v !== null);
    }

    private function dispatch(string $event, array $data): void
    {
        // D3 FIX: Validate event_type format before sending to the ingestor.
        if (! $this->isValidEventType($event)) {
            error_log('[SOCWarden] Invalid event type format, dropping event: ' . $event);
            return;
        }

        $payload = $this->buildPayload($event, $data);

        try {
            $this->send($payload);
        } catch (\Throwable $e) {
            error_log('[SOCWarden] Failed to send event: ' . $e->getMessage());
        }
    }

    /**
     * Validate the event type against the ingestor's required format.
     * Pattern: ^[a-z][a-z0-9]{0,29}(\.[a-z][a-z0-9_]{0,29}){1,3}$
     */
    private function isValidEventType(string $event): bool
    {
        return (bool) preg_match('/^[a-z][a-z0-9]{0,29}(\.[a-z][a-z0-9_]{0,29}){1,3}$/', $event);
    }

    private function buildPayload(string $event, array $data): array
    {
        $payload = [
            'event' => $event,
            'source' => 'sdk',
        ];

        foreach (['actor_id', 'actor_email', 'ip', 'user_agent', 'metadata', 'timestamp'] as $field) {
            if (isset($data[$field])) {
                $payload[$field] = $data[$field];
            }
        }

        if ($this->autoContext) {
            $payload['context'] = $this->collectContext();
        }

        return $payload;
    }

    private function collectContext(): array
    {
        $context = [
            'sdk' => [
                'name' => self::SDK_NAME,
                'version' => self::SDK_VERSION,
            ],
            'server' => [
                'hostname' => gethostname(),
                'runtime' => 'PHP ' . PHP_VERSION,
                'pid' => getmypid(),
            ],
        ];

        if ($this->request !== null) {
            $uri = $this->request->getUri();
            $context['request'] = [
                'method' => $this->request->getMethod(),
                'path' => $uri->getPath(),
                'query_string' => $this->sanitizeQueryString($uri->getQuery()),
                'referer' => $this->getHeader('Referer'),
                'origin' => $this->getHeader('Origin'),
                'content_type' => $this->getHeader('Content-Type'),
                'accept_language' => $this->getHeader('Accept-Language'),
                'request_id' => $this->getHeader('X-Request-ID') ?? $this->getHeader('X-Correlation-ID'),
            ];

            // D1 FIX: X-SOCWarden-Context header removed — trusting arbitrary HTTP headers
            // allows any client to spoof server-side metadata. Server context is collected
            // locally by the SDK and must not be merged from incoming request headers.
        }

        return $context;
    }

    private function getHeader(string $name): ?string
    {
        if ($this->request === null) {
            return null;
        }

        $values = $this->request->getHeader($name);

        return $values[0] ?? null;
    }

    private function sanitizeQueryString(string $qs): string
    {
        if ($qs === '') {
            return '';
        }

        $sensitive = ['token', 'key', 'password', 'secret', 'code', 'auth', 'session', 'csrf'];
        $parts = [];

        foreach (explode('&', $qs) as $pair) {
            $kv = explode('=', $pair, 2);
            $paramName = strtolower($kv[0]);

            foreach ($sensitive as $s) {
                if (str_contains($paramName, $s)) {
                    $kv[1] = '[REDACTED]';
                    break;
                }
            }

            $parts[] = implode('=', $kv);
        }

        return implode('&', $parts);
    }

    private function send(array $payload): array
    {
        // D6 FIX: Backoff state is stored in instance variables (in-memory) instead
        // of shared temp files. Temp file names derived from md5(endpoint+apiKey)[:8]
        // were brute-forceable on shared hosting.
        $now = time();
        if ($this->backoffUntil > 0 && $now < $this->backoffUntil) {
            // During backoff, send a lightweight probe every 5 min to check if quota is restored
            if ($now - $this->lastProbe < self::PROBE_INTERVAL) {
                return ['error' => true, 'status' => 429, 'backoff' => true];
            }
            $this->lastProbe = $now;
        }

        try {
            $response = $this->http->post('/v1/events', [
                'json' => $payload,
            ]);
        } catch (RequestException $e) {
            $response = $e->getResponse();
            if ($response === null) {
                throw $e;
            }

            if ($response->getStatusCode() === 429) {
                $retryAfter = (int) ($response->getHeaderLine('Retry-After') ?: self::BACKOFF_DURATION);
                $this->backoffUntil = $now + $retryAfter;
                error_log('[SOCWarden] Quota exceeded (429). Backing off for ' . $retryAfter . 's');

                return ['error' => true, 'status' => 429, 'retry_after' => $retryAfter];
            }

            error_log('[SOCWarden] Event send failed: HTTP ' . $response->getStatusCode());

            return ['error' => true, 'status' => $response->getStatusCode()];
        }

        // Clear backoff on any successful response
        if ($this->backoffUntil > 0) {
            $this->backoffUntil = 0;
            $this->lastProbe = 0;
        }

        $body = (string) $response->getBody();
        $decoded = json_decode($body, true);

        return is_array($decoded) ? $decoded : [];
    }
}
