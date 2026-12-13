<?php
declare(strict_types=1);

/**
 * A token is stored in the session and required on state-changing POSTs.
 */

function csrf_token(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    $_SESSION["csrf_token"] ??= bin2hex(random_bytes(32));
    return $_SESSION["csrf_token"];
}

function csrf_validate(?string $token): bool
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }

    return $token !== null && $token !== ''
        && isset($_SESSION["csrf_token"])
        && hash_equals($_SESSION["csrf_token"], $token);
}
