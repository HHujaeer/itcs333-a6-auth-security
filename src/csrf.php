<?php
declare(strict_types=1);

function secure_session_start(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');

    ini_set('session.use_strict_mode', '1');   // defense against {session fixation} / {sessionID guessing}
    ini_set('session.use_only_cookies', '1');  // accepting cookies from URL is a dumb idea security-wise
    ini_set('session.use_trans_sid', '0');

    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'secure'   => $https,   // forces HTTPS when possible
        'httponly' => true,     // prevents JS from reading this
        'samesite' => 'Lax',    // prevents cross-site requests from sending the cookie via POST
    ]);
    session_start();
}

function csrf_token(): string
{
    secure_session_start();
    if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool
{
    secure_session_start();
    if ($token === null || $token === '') {
        return false;
    }
    $expected = $_SESSION['csrf_token'] ?? null;
    if (!is_string($expected) || $expected === '') {
        return false;
    }
    return hash_equals($expected, $token);
}

function csrf_require(): void
{
    $token = $_POST['csrf_token'] ?? null;
    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Invalid or missing CSRF token.';
        exit;
    }
}

function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
