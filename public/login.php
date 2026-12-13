<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;
    $username = trim((string) filter_input(INPUT_POST, 'username'));
    $password = filter_input(INPUT_POST, 'password');

    if (!is_string($token) || !csrf_validate($token)) {
        http_response_code(403);
        $error = 'Invalid CSRF token.';
    } elseif ($username === '' || !is_string($password) || $password === '' || str_contains($password, "\0")) {
        $error = 'Enter a username and password.';
    } else {
        $user = user_find($username);
        if ($user && password_verify($password, $user['password_hash'])) {
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            header('Location: dashboard.php', true, 302);
            exit;
        }
        $error = 'Invalid username or password.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= csrf_token() ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <?php if (isset($error)): ?>
    <p><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
</body></html>
