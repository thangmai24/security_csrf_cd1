<?php
require 'vendor/autoload.php';
use Predis\Client;

// ---------------------------
// Session cookie security
// ---------------------------
// Set secure cookie params BEFORE session_start()
// Adjust 'secure' => true only if using HTTPS in your environment.
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '', 
    'secure' => false,   // <-- set true in production with HTTPS
    'httponly' => true,
    'samesite' => 'Lax'
]);

// Basic CSP to mitigate XSS (adjust as needed)
header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';");

session_start();

// ===========================
// 1. Kết nối Redis
// ===========================
$redis = new Client([
    'scheme' => 'tcp',
    'host'   => 'my_redis',
    'port'   => 6379,
]);

// ===========================
// 2. Session & Model
// ===========================
require_once 'models/UserModel.php';
$userModel = new UserModel();

$user = NULL;
$_id = NULL;


function e($v) {
    return htmlspecialchars($v ?? '', ENT_QUOTES, 'UTF-8');
}

$raw_id = filter_input(INPUT_GET, 'id', FILTER_SANITIZE_NUMBER_INT);
if ($raw_id !== null && $raw_id !== false && $raw_id !== '') {
    $_id = (int)$raw_id;

    $user = $userModel->findUserById($_id);
}


if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
// Lưu token vào Redis với TTL = 300 giây (5 phút)
$csrfToken = $_SESSION['csrf_token'];
$redis->setex("csrf:$csrfToken", 300, "valid");


if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['submit'])) {

    $submittedCsrfToken = $_POST['csrf_token'] ?? '';

    $storedToken = $redis->get("csrf:$submittedCsrfToken");
    if (!$storedToken || $submittedCsrfToken !== $_SESSION['csrf_token']) {
        http_response_code(400);
        die("<h2>CSRF token invalid or expired. Please reload the form and try again.</h2>");
    }

    // Xóa token trong Redis ngay sau khi sử dụng (chỉ dùng 1 lần)
    $redis->del("csrf:$submittedCsrfToken");
    unset($_SESSION['csrf_token']);


    $name = trim((string)($_POST['name'] ?? ''));
    $password = $_POST['password'] ?? '';

    // Basic validations
    if ($name === '' || mb_strlen($name) > 200) {
        die("<h2>Name is required and must be <= 200 characters.</h2>");
    }
    if ($password !== '' && mb_strlen($password) < 3) {
        die("<h2>Password must be at least 3 characters.</h2>");
    }

   
    $name_for_db = strip_tags($name);


    if ($password !== '') {
        $password_hash = password_hash($password, PASSWORD_DEFAULT);
    } else {
        $password_hash = null;
    }

    $data = [
        'id' => $_POST['id'] ?? null,
        'name' => $name_for_db,
      
        'password_hash' => $password_hash
    ];


    if (!empty($_id)) {
        $userModel->updateUser($data);
    } else {
        $userModel->insertUser($data);
    }

  
    header('Location: list_users.php');
    exit;
}

?><!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>User form</title>
    <?php include 'views/meta.php' ?>
</head>
<body>
    <?php include 'views/header.php'?>
    <div class="container">
        <?php if ($user || !isset($_id)) { ?>
            <div class="alert alert-warning" role="alert">
                User form
            </div>
            <form method="POST" autocomplete="off" novalidate>
                <!-- Thêm CSRF token vào form -->
                <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                <input type="hidden" name="id" value="<?php echo e($_id ?? ''); ?>">

                <div class="form-group">
                    <label for="name">Name</label>
                    <input
                        id="name"
                        class="form-control"
                        name="name"
                        placeholder="Name"
                        value="<?php echo e($user[0]['name'] ?? ''); ?>"
                        maxlength="200"
                        required>
                </div>

                <div class="form-group">
                    <label for="password">Password</label>
                    <!-- Note: leave password blank when editing user; if filled, update -->
                    <input id="password" type="password" name="password" class="form-control" placeholder="Password" autocomplete="new-password" minlength="6">
                </div>

                <button type="submit" name="submit" value="submit" class="btn btn-primary">Submit</button>
            </form>
        <?php } else { ?>
            <div class="alert alert-success" role="alert">
                User not found!
            </div>
        <?php } ?>
    </div>
</body>
</html>
