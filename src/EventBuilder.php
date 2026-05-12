<?php

declare(strict_types=1);

namespace SOCWarden;

class EventBuilder
{
    private string $event;

    private array $data = [];

    private SOCWarden $client;

    public function __construct(string $event, SOCWarden $client)
    {
        $this->event = $event;
        $this->client = $client;
    }

    /**
     * Set the actor (user) who triggered the event.
     *
     * Accepts a string ID, optionally with an email.
     *
     *   ->actor('usr_123')
     *   ->actor('usr_123', 'john@example.com')
     */
    public function actor(string $actorId, ?string $email = null): static
    {
        $this->data['actor_id'] = $actorId;
        if ($email !== null) {
            // Validate email format to match the same guard as SOCWarden::track().
            if (filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
                $this->data['actor_email'] = $email;
            } else {
                error_log('[SOCWarden] Invalid actor email format in EventBuilder::actor(), field dropped.');
            }
        }

        return $this;
    }

    /**
     * Set the actor ID directly.
     */
    public function actorId(string $id): static
    {
        $this->data['actor_id'] = $id;

        return $this;
    }

    /**
     * Set the actor email directly.
     */
    public function actorEmail(string $email): static
    {
        // Validate email format to match the same guard as SOCWarden::track().
        if (filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
            $this->data['actor_email'] = $email;
        } else {
            error_log('[SOCWarden] Invalid actor email format in EventBuilder::actorEmail(), field dropped.');
        }

        return $this;
    }

    /**
     * Set the source IP address.
     */
    public function ip(string $ip): static
    {
        // Validate IP format to match the same guard as SOCWarden::track().
        if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $this->data['ip'] = $ip;
        } else {
            error_log('[SOCWarden] Invalid IP address format in EventBuilder::ip(), field dropped.');
        }

        return $this;
    }

    /**
     * Set the user agent string.
     */
    public function userAgent(string $ua): static
    {
        $this->data['user_agent'] = $ua;

        return $this;
    }

    /**
     * Set custom metadata. Merges with any previously set metadata.
     *
     *   ->metadata(['role' => 'admin', 'action' => 'export'])
     */
    public function metadata(array $metadata): static
    {
        $this->data['metadata'] = array_merge($this->data['metadata'] ?? [], $metadata);

        return $this;
    }

    /**
     * Set a single metadata key-value pair.
     *
     *   ->meta('role', 'admin')
     */
    public function meta(string $key, mixed $value): static
    {
        $this->data['metadata'] ??= [];
        $this->data['metadata'][$key] = $value;

        return $this;
    }

    /**
     * Set the event timestamp.
     *
     * Accepts a DateTimeInterface or an ISO 8601 string.
     */
    public function timestamp(\DateTimeInterface|string $timestamp): static
    {
        if ($timestamp instanceof \DateTimeInterface) {
            $this->data['timestamp'] = $timestamp->format('c');
        } else {
            // Validate ISO 8601 string to match the same guard as SOCWarden::track().
            $parsed = \DateTimeImmutable::createFromFormat(\DateTimeInterface::ATOM, $timestamp)
                ?: \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $timestamp)
                ?: false;
            if ($parsed !== false) {
                $this->data['timestamp'] = $timestamp;
            } else {
                error_log('[SOCWarden] Invalid timestamp format in EventBuilder::timestamp(), field dropped. Use ISO 8601.');
            }
        }

        return $this;
    }

    /**
     * Set the event severity hint for the enricher.
     */
    public function severity(string $severity): static
    {
        $this->data['metadata'] ??= [];
        $this->data['metadata']['_severity'] = $severity;

        return $this;
    }

    /**
     * Attach the resource that was acted upon.
     *
     *   ->resource('Order', 42)
     *   ->resource('Report')
     */
    public function resource(string $type, string|int|null $id = null): static
    {
        $this->data['metadata'] ??= [];
        $this->data['metadata']['resource_type'] = $type;
        if ($id !== null) {
            $this->data['metadata']['resource_id'] = (string) $id;
        }

        return $this;
    }

    /**
     * Send the event via the SOCWarden client.
     */
    public function send(): void
    {
        $this->client->trackData($this->event, $this->data);
    }

    /**
     * Get the built data array (for testing/inspection).
     */
    public function toArray(): array
    {
        return array_merge(['event' => $this->event], $this->data);
    }
}
