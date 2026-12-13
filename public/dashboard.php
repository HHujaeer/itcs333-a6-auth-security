<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

if (empty($_SESSION['user_id'])) {
    header('Location: login.php', true, 302);
    exit;
}

// prevents caching authenticated pages
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

$name = (string)($_SESSION['username'] ?? 'user');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= e($name) ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>
