<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require(); // 403 for missing/invalid token

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (!preg_match('/^[A-Za-z0-9_.-]{3,50}$/', $username)) {
        $error = 'Username must be 3-50 characters: letters, digits, _ . -';
    } elseif (strlen($password) < 8) {
        $error = 'Password must be at least 8 characters.';
    } elseif (strlen($password) > 72) { // bcrypt has a limit of 72 bytes
        $error = 'Password must be at most 72 bytes.';
    } elseif (!user_create($username, $password)) {
        $error = 'That username is not available.';
    } else {
        header('Location: login.php', true, 302);
        exit;
    }
    http_response_code(400);
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
    <label>Username <input name="username" value="<?= e($username) ?>" required maxlength="50"></label><br>
    <label>Password <input type="password" name="password" required minlength="8" autocomplete="new-password"></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Already have an account?</a></p>
</body></html>
