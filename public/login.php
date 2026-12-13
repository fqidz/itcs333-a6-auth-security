<?php
declare(strict_types=1);
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);
// ITCS333 A6 starter — login page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

// TODO: on POST validate CSRF, verify credentials (password_verify),
//       REGENERATE the session id, store the user id in the session,
//       then redirect to dashboard.php. On GET render the form (CSRF field).

csrf_token();

$error = null;
$method = $_SERVER["REQUEST_METHOD"];
if ($method === "POST") {
    if (!csrf_validate($_POST["csrf_token"])) {
        $error = "Invalid CSRF token.";
    } else {
        $hash = password_hash($_POST["password"], PASSWORD_DEFAULT);
        $stmt = users_pdo()->prepare('SELECT id FROM users WHERE username = ? AND password_hash = ?');
        $stmt->execute([$_POST["username"], $hash]);
        $row = $stmt->fetch();
        if (isset($row)) {
            $_SESSION["user_id"] = $row;
            session_regenerate_id();
        } else {
            $error = "Invalid username or password.";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= $_SESSION["csrf_token"] ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <?php if (isset($error)): ?>
    <p><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
</body></html>
