<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
secure_session_start();

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_require();

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    $user = user_find($username);
    // always runs password verify so hackers cannot detect if the user exists
    // or not based on timing differences, this is likely not that important
    // since network latency would make this difficult to guess.
    $dummy = 'thisIsADummyStringThatIsUnlikelyToBeAnyone\'sPasswordIThinkSoAnyways_#%';
    $ok = password_verify($password, $user['password_hash'] ?? $dummy);

    if ($user !== null && $ok) {
        session_regenerate_id(true);               // defense against session fixation
        $_SESSION['user_id']  = (int)$user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32)); // generates a fresh token

        header('Location: dashboard.php', true, 302);
        exit;
    }

    http_response_code(401);
    $error = 'Invalid username or password.';
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($error !== ''): ?><p role="alert"><?= e($error) ?></p><?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
    <label>Username <input name="username" value="<?= e($username) ?>" required></label><br>
    <label>Password <input type="password" name="password" required autocomplete="current-password"></label><br>
    <button type="submit">Login</button>
  </form>
  <p><a href="register.php">Create an account</a></p>
</body></html>
