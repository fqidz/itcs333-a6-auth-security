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
    } elseif (user_create($username, $password)) {
        header('Location: login.php', true, 302);
        exit;
    } else {
        $error = 'Registration failed. Try another username.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= csrf_token() ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <?php if (isset($error)): ?>
    <p><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
</body></html>
