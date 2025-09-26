<?php
require 'vendor/autoload.php';
use Predis\Client;

// ===========================
// 0. Session cookie security
// ===========================
// set cookie params before session_start()
// Set 'secure' => true in production (HTTPS)
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => false,
    'httponly' => true,
    'samesite' => 'Strict'
]);

// Basic CSP header (adjust to your needs)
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

require_once 'models/UserModel.php';
$userModel = new UserModel();

// ===========================
// 2. Sinh CSRF token nếu chưa có
// ===========================
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];
$redis->setex("csrf:$csrfToken", 300, "valid");

// Helper: safe output
function e($v) {
    return htmlspecialchars($v ?? '', ENT_QUOTES, 'UTF-8');
}

// ===========================
// 3. Xử lý khi submit form
// ===========================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['submit'])) {
    // Light sanitization
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $submittedCsrfToken = $_POST['csrf_token'] ?? '';

    // Validate minimal
    if ($username === '' || $password === '') {
        $redis->set("auth:message", "Username and password are required.");
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    // 3.1 Kiểm tra CSRF token (Redis)
    $storedToken = $redis->get("csrf:$submittedCsrfToken");
    if (!$storedToken || $submittedCsrfToken !== $_SESSION['csrf_token']) {
        // Token không hợp lệ hoặc đã hết hạn
        $redis->set("auth:message", "CSRF token invalid or expired. Please refresh the page and try again.");
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }

    // Token hợp lệ => Xóa token để chống replay attack
    $redis->del("csrf:$submittedCsrfToken");
    unset($_SESSION['csrf_token']);

    // 3.2 Kiểm tra username/password thông qua model (model phải dùng prepared statements)
    // IMPORTANT: UserModel::auth should return user data only if credentials valid
    $user = $userModel->auth($username, $password);

    if ($user) {
        // Successful login
        $userId = $user[0]['id'];

        // Regenerate session id to prevent fixation
        session_regenerate_id(true);

        // Create login token (server-side) and store mapping in Redis
        $loginToken = bin2hex(random_bytes(32));
        $redis->setex("login_token:$loginToken", 60 * 60 * 24, $userId); // TTL e.g. 1 day

        // Set an HttpOnly cookie for authentication (safer than localStorage).
        // Note: setcookie must be called before any output.
        // Use 'Secure' => true in production with HTTPS.
        setcookie('auth_token', $loginToken, [
            'expires' => time() + 60 * 60 * 24, // 1 day
            'path' => '/',
            'domain' => '', // set your domain
            'secure' => false, // true in production (HTTPS)
            'httponly' => true,
            'samesite' => 'Strict'
        ]);

        // Optionally set some Redis keys for quick lookup
        $redis->set("user:$userId:token", $loginToken);
        $redis->set("user:$userId:message", 'Login successful');

        // Redirect to protected page
        header('Location: list_users.php');
        exit;
    } else {
        $redis->set("auth:message", 'Login failed: Invalid username or password');
        header('Location: ' . $_SERVER['REQUEST_URI']);
        exit;
    }
}
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Login</title>
    <?php include 'views/meta.php' ?>
</head>
<body>
    <?php include 'views/header.php' ?>

    <div class="container">
        <div id="loginbox" style="margin-top:50px;" 
             class="mainbox col-md-6 col-md-offset-3 col-sm-8 col-sm-offset-2">
            <div class="panel panel-info">
                <div class="panel-heading">
                    <div class="panel-title">Login</div>
                    <div style="float:right; font-size:80%; position:relative; top:-10px">
                        <a href="#">Forgot password?</a>
                    </div>
                </div>

                <div style="padding-top:30px" class="panel-body">

                    <!-- Hiển thị thông báo từ Redis (escape trước khi in) -->
                    <?php
                    $message = $redis->get("auth:message");
                    if ($message) {
                        echo "<div class='alert alert-danger'>" . e($message) . "</div>";
                        $redis->del("auth:message"); // Xóa sau khi hiển thị
                    }
                    ?>

                    <!-- Form đăng nhập -->
                    <form method="post" class="form-horizontal" role="form" autocomplete="off" novalidate>
                        <!-- CSRF token hidden field -->
                        <input type="hidden" name="csrf_token" 
                               value="<?php echo e($csrfToken); ?>">

                        <div class="margin-bottom-25 input-group">
                            <span class="input-group-addon">
                                <i class="glyphicon glyphicon-user"></i>
                            </span>
                            <input id="login-username" 
                                   type="text" 
                                   class="form-control" 
                                   name="username" 
                                   placeholder="Username or Email" 
                                   required>
                        </div>

                        <div class="margin-bottom-25 input-group">
                            <span class="input-group-addon">
                                <i class="glyphicon glyphicon-lock"></i>
                            </span>
                            <input id="login-password" 
                                   type="password" 
                                   class="form-control" 
                                   name="password" 
                                   placeholder="Password" 
                                   required>
                        </div>

                        <div class="margin-bottom-25">
                            <input type="checkbox" name="remember" id="remember">
                            <label for="remember">Remember Me</label>
                        </div>

                        <div class="margin-bottom-25 input-group">
                            <div class="col-sm-12 controls">
                                <button type="submit" name="submit" value="submit" 
                                        class="btn btn-primary">
                                    Submit
                                </button>
                                <a id="btn-fblogin" href="#" class="btn btn-primary">Login with Facebook</a>
                            </div>
                        </div>

                        <div class="form-group">
                            <div class="col-md-12 control">
                                Don't have an account?
                                <a href="form_user.php">Sign Up Here</a>
                            </div>
                        </div>
                    </form>

                </div>
            </div>
        </div>
    </div>
</body>
</html>
