<?php
require_once 'models/UserModel.php';

// -----------------------------
// Hàm escape output chống XSS
// -----------------------------
function e($data) {
    return htmlspecialchars($data ?? '', ENT_QUOTES, 'UTF-8');
}

session_start();

// -----------------------------
// Validate & sanitize GET id
// -----------------------------
$id = null;
if (!empty($_GET['id'])) {
    if (ctype_digit($_GET['id'])) {
        $id = (int) $_GET['id'];
    } else {
        die("Invalid ID format");
    }
} else {
    die("Missing user ID");
}

// -----------------------------
// Lấy user từ DB
// -----------------------------
$userModel = new UserModel();
$user = $userModel->findUserById($id);

// Nếu không tìm thấy user
if (empty($user)) {
    $user = null;
}

?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>User Details</title>
    <?php include 'views/meta.php'; ?>
</head>
<body>
<?php include 'views/header.php'; ?>

<div class="container">
    <?php if ($user) { ?>
        <div class="alert alert-warning" role="alert">
            User profile
        </div>

        <form method="POST">
            <!-- Hidden field để giữ ID, đã escape -->
            <input type="hidden" name="id" value="<?php echo e($id); ?>">

            <div class="form-group">
                <label for="name">Name</label>
                <span><?php echo e($user[0]['name'] ?? ''); ?></span>
            </div>

            <div class="form-group">
                <label for="fullname">Fullname</label>
                <span><?php echo e($user[0]['fullname'] ?? ''); ?></span>
            </div>

            <div class="form-group">
                <label for="email">Email</label>
                <span><?php echo e($user[0]['email'] ?? ''); ?></span>
            </div>
        </form>

    <?php } else { ?>
        <div class="alert alert-danger" role="alert">
            User not found!
        </div>
    <?php } ?>
</div>
</body>
</html>
