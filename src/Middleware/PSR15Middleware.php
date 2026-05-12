<?php

declare(strict_types=1);

namespace SOCWarden\Middleware;

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use SOCWarden\SOCWarden;

/**
 * PSR-15 middleware that captures the current request for SOCWarden context extraction.
 *
 * Add this middleware to your stack so that all tracked events automatically include
 * request context (method, path, query, IP, user agent, referer, browser context).
 *
 * Works with any PSR-15 compatible framework (Slim, Mezzio, etc.).
 */
class PSR15Middleware implements MiddlewareInterface
{
    public function __construct(private SOCWarden $client) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $this->client->setRequest($request);

        return $handler->handle($request);
    }
}
