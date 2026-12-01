<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Browser hardening headers. The pages run a terminal and destructive actions, so they must never be framed.
 * The CSP limits framing, plugins, <base> and form targets, allows scripts only from this site and the
 * pinned CDN (each tag also carries an SRI hash), and limits fetch/XHR to this site so an injected script
 * cannot send data elsewhere. 'unsafe-inline' stays because the views use inline scripts and handlers.
 */
class SecurityHeaders
{
    public const CONTENT_SECURITY_POLICY = "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; "
        ."script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; connect-src 'self'";

    public const HSTS = 'max-age=31536000; includeSubDomains';

    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
        $response->headers->set('Content-Security-Policy', self::CONTENT_SECURITY_POLICY);

        // Over plain HTTP the header is ignored by browsers and would only pin a misconfigured host.
        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', self::HSTS);
        }

        return $response;
    }
}
