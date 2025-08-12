<?php

include_once 'templates/header.php';
include_once '../FetchDataController.php';
include_once '../constant.php';

// Initialize error message
$error = "";
session_start();

// Generate a new session ID to prevent session fixation
session_regenerate_id(true);

// Check if the form is submitted
if ($_SERVER['REQUEST_METHOD'] === "POST") {
    if (isset($_POST['login'])) {

        // Sanitize user input to prevent XSS
        $current_user = filter_var($_POST['email'], FILTER_SANITIZE_EMAIL);
        $current_password = $_POST['password'];

        // Validate email format
        if (!filter_var($current_user, FILTER_VALIDATE_EMAIL)) {
            $error = "Invalid email format.";
        } else {
            // Use prepared statements to prevent SQL injection
            $query = "SELECT userid, email, password, role, username FROM users WHERE email = ? LIMIT 1";
            if ($stmt = mysqli_prepare($conn, $query)) {
                mysqli_stmt_bind_param($stmt, "s", $current_user);
                mysqli_stmt_execute($stmt);
                $result = mysqli_stmt_get_result($stmt);

                // Check if user exists
                if (mysqli_num_rows($result) == 1) {
                    $user = mysqli_fetch_assoc($result);

                    // Verify the password using password_verify()
                    if (password_verify($current_password, $user['password'])) {
                        $_SESSION['email'] = $user['email'];
                        $_SESSION['name'] = $user['username'];
                        $_SESSION['role'] = $user['role'];
                        $_SESSION['userid'] = $user['userid'];

                        // Redirect to the dashboard
                        header("Location: " . APP_PATH . "admin/dashboard.php");
                        exit();
                    } else {
                        $error = "Invalid password.";
                    }
                } else {
                    $error = "No account found with this email.";
                }

                // Close the statement
                mysqli_stmt_close($stmt);
            } else {
                $error = "Database query failed.";
            }
        }
    }
}

?>

<style>
body, html {
    margin: 0;
    padding: 0;
    height: 100%;
    overflow-x: hidden;
}

.main-login {
    height: 100vh;
    overflow: hidden;
}

.login-form .container {
    max-width: 100%;
    padding: 0;
}

.login-form .row {
    height: 100vh;
    margin: 0;
}

.login-form .col-lg-6:first-child {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 40px;
}

.login-form .col-lg-6:first-child form {
    width: 100%;
    max-width: 400px;
}

.login-form .col-lg-6:first-child form img {
    max-width: 100%;
    max-height: 120px;
    width: auto;
    height: auto;
    display: block;
    margin: 0 auto 80px auto;
    object-fit: contain;
}

.login-form .col-lg-6:first-child form .email {
    margin: 30px 0;
}

.login-form .col-lg-6:first-child form .email:last-of-type {
    margin-bottom: 40px;
}

.left-login-image {
    padding: 0;
    height: 100vh;
}

.image-container {
    position: relative;
    height: 100%;
    width: 100%;
}

.image-container img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: block;
}

.overlay {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0, 0, 0, 0.4);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
}

.overlay p {
    color: white;
    font-size: 2rem;
    text-align: center;
    font-style: italic;
    margin: 0;
}

@media (max-width: 991px) {
    .login-form .row {
        flex-direction: column;
    }
    
    .left-login-image {
        height: 50vh;
        order: -1;
    }
    
    .overlay p {
        font-size: 1.5rem;
    }
}
</style>

<div class="main-login">
    <div class="login-form">
        <div class="container">
            <div class="row">
                <div class="col-lg-6">
                    <form action="" method="POST">
                        <img src="../assets/images/logo/<?php echo urlencode($logo); ?>" alt="logo">
                        <div class="email my-4">
                            <input type="email" name="email" placeholder="Enter Your Email" required>
                        </div>
                        <div class="email my-4">
                            <input type="password" name="password" placeholder="Enter Your Password" required>
                        </div>
                        <!-- Display the error message here if it exists -->
                        <?php if (!empty($error)) : ?>
                            <div id="errorMsg" class="alert alert-danger" role="alert">
                                <?php echo htmlspecialchars($error); ?>
                            </div>
                        <?php endif; ?>
                        <div class="">
                            <button class="btn login-btn my-1" type="submit" name="login">Login</button>
                        </div>
                    </form>
                </div>

                <div class="col-lg-6 left-login-image">
                    <div class="image-container">
                        <img src="../assets/images/login.jpg" alt="">
                        <div class="overlay">
                            <p>Education is the most powerful weapon which you can use to change the world.</p>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include_once "templates/footer.php" ?>

<script>
    // Check if there is an error message, and hide it after 3 seconds
    document.addEventListener("DOMContentLoaded", function () {
        const errorMsg = document.getElementById("errorMsg");

        if (errorMsg && errorMsg.innerText.trim() !== "") {
            errorMsg.classList.add("d-block");
            setTimeout(() => {
                errorMsg.style.display = 'none';
                errorMsg.classList.remove("d-block");
            }, 3000); // 3 seconds delay
        }
    });
</script>