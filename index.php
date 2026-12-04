<?php
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/config.php';
if (!empty($_SESSION['user_id'])) { header('Location: dashboard.php'); exit; }
$error = ''; $notice = take_flash();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $action = $_POST['action'] ?? '';
    try {
        if ($action === 'register') {
            $username = trim((string)($_POST['username'] ?? ''));
            $email = strtolower(trim((string)($_POST['email'] ?? '')));
            $password = (string)($_POST['password'] ?? '');
            if (!preg_match('/^[A-Za-z0-9_]{3,30}$/', $username)) throw new RuntimeException('Username must be 3–30 characters (letters, numbers, underscore).');
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190) throw new RuntimeException('Enter a valid email address.');
            if (strlen($password) < 10 || strlen($password) > 72) throw new RuntimeException('Password must be 10–72 characters long.');
            $stmt = db()->prepare('INSERT INTO users (username, email, password_hash) VALUES (:username, :email, :hash)');
            $stmt->execute(['username'=>$username, 'email'=>$email, 'hash'=>password_hash($password, PASSWORD_DEFAULT)]);
            flash('Account created successfully. Sign in to continue.');
            header('Location: index.php'); exit;
        }
        if ($action === 'login') {
            $email = strtolower(trim((string)($_POST['email'] ?? '')));
            $password = (string)($_POST['password'] ?? '');
            $stmt = db()->prepare('SELECT id, username, email, password_hash FROM users WHERE email = :email LIMIT 1');
            $stmt->execute(['email'=>$email]); $user = $stmt->fetch();
            if (!$user || !password_verify($password, $user['password_hash'])) throw new RuntimeException('Invalid email or password.');
            if (password_needs_rehash($user['password_hash'], PASSWORD_DEFAULT)) {
                $update = db()->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
                $update->execute(['hash'=>password_hash($password, PASSWORD_DEFAULT), 'id'=>$user['id']]);
            }
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int)$user['id']; $_SESSION['username'] = $user['username'];
            $_SESSION['last_activity'] = time(); $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            header('Location: dashboard.php'); exit;
        }
        throw new RuntimeException('Unknown request.');
    } catch (PDOException $ex) {
        $error = $ex->getCode() === '23000' ? 'That username or email is already registered.' : 'A database error occurred. Check your setup and try again.';
    } catch (RuntimeException $ex) { $error = $ex->getMessage(); }
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#080d1e">
<title>CampusSecure | Student Project Portal</title>
<style nonce="<?= e($cspNonce) ?>">
:root{--bg:#080d1e;--panel:rgba(15,23,48,.78);--line:rgba(255,255,255,.13);--white:#f7f8ff;--muted:#aab4d0;--cyan:#69e6ff;--violet:#a78bfa;--pink:#ff8bd1}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;background:var(--bg);color:var(--white);font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Arial,sans-serif;overflow-x:hidden}
body:before{content:"";position:fixed;inset:0;z-index:-3;background:linear-gradient(115deg,rgba(7,11,27,.96),rgba(11,17,42,.82) 48%,rgba(17,10,42,.88)),url('https://images.unsplash.com/photo-1519389950473-47ba0277781c?auto=format&fit=crop&w=2000&q=85') center/cover no-repeat;transform:scale(1.04)}
body:after{content:"";position:fixed;inset:0;z-index:-2;pointer-events:none;background:radial-gradient(600px circle at var(--mx,50%) var(--my,50%),rgba(80,220,255,.15),transparent 48%),radial-gradient(500px circle at 80% 15%,rgba(167,139,250,.13),transparent 60%)}
a{color:inherit;text-decoration:none}.topbar{max-width:1240px;margin:auto;padding:24px 5%;display:flex;justify-content:space-between;align-items:center;gap:20px}.brand{display:flex;align-items:center;gap:11px;font-weight:800;letter-spacing:.2px}.brand-mark{width:39px;height:39px;border-radius:13px;display:grid;place-items:center;background:linear-gradient(135deg,var(--cyan),var(--violet));color:#09101f;font-size:19px;box-shadow:0 0 28px #69e6ff44}.brand small{display:block;font-size:10px;letter-spacing:2px;color:var(--muted);font-weight:600;margin-top:2px}.top-links{display:flex;align-items:center;gap:24px;color:#c8d0e7;font-size:13px}.top-links a:hover{color:var(--cyan)}.top-pill{padding:10px 15px;border:1px solid var(--line);border-radius:99px}
.shell{width:min(1240px,90%);margin:22px auto 70px;display:grid;grid-template-columns:1.1fr .9fr;gap:46px;align-items:center}
.hero{position:relative;padding:32px 0}.eyebrow{display:inline-flex;align-items:center;gap:9px;color:var(--cyan);font-size:11px;font-weight:800;letter-spacing:2.4px;text-transform:uppercase}.pulse{width:7px;height:7px;border-radius:50%;background:#6df2bd;box-shadow:0 0 12px #6df2bd}
h1{font-size:clamp(42px,5.5vw,72px);line-height:1.04;letter-spacing:-3px;margin:22px 0 18px;max-width:650px}.gradient{background:linear-gradient(90deg,#fff 10%,var(--cyan) 52%,#c6aaff);-webkit-background-clip:text;background-clip:text;color:transparent}.lead{max-width:560px;color:#b9c3dc;font-size:16px;line-height:1.8}.feature-row{display:flex;flex-wrap:wrap;gap:10px;margin:26px 0}.feature{border:1px solid var(--line);background:#ffffff08;padding:10px 13px;border-radius:99px;color:#dbe5ff;font-size:12px;backdrop-filter:blur(10px)}.feature b{color:var(--cyan);margin-right:6px}
.visual-stage{position:relative;margin-top:30px;max-width:570px;perspective:1000px}.visual-img{width:100%;height:245px;object-fit:cover;border-radius:22px;border:1px solid #ffffff30;box-shadow:0 28px 80px #0008;transform:rotateY(-7deg) rotateX(3deg);transition:transform .18s ease-out;will-change:transform;display:block}.visual-glow{position:absolute;inset:-2px;border-radius:24px;pointer-events:none;box-shadow:0 0 55px #69e6ff20}.float-card{position:absolute;right:-18px;bottom:20px;padding:14px 17px;border:1px solid #ffffff26;background:rgba(12,19,42,.82);backdrop-filter:blur(16px);border-radius:15px;box-shadow:0 15px 40px #0006;font-size:12px;color:#dce8ff}.float-card strong{display:block;font-size:16px;color:var(--cyan);margin-bottom:3px}
.auth-card{position:relative;background:var(--panel);border:1px solid #ffffff22;border-radius:26px;padding:30px;box-shadow:0 28px 90px #0008;backdrop-filter:blur(24px);overflow:hidden;isolation:isolate;transition:transform .2s ease,box-shadow .2s ease}.auth-card:before{content:"";position:absolute;inset:-1px;z-index:-1;opacity:.6;background:radial-gradient(350px circle at var(--cx,50%) var(--cy,0%),#69e6ff25,transparent 60%)}.auth-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px}.auth-head h2{font-size:25px;margin:0}.secure-tag{font-size:10px;letter-spacing:1px;color:#8fffd1;border:1px solid #8fffd155;padding:7px 9px;border-radius:99px}.tabs{display:grid;grid-template-columns:1fr 1fr;gap:7px;background:#080e20;padding:5px;border-radius:12px;margin-bottom:23px}.tabs button{border:0;background:transparent;color:#aeb9d3;padding:12px;border-radius:9px;font-weight:700;cursor:pointer}.tabs button.active{background:linear-gradient(110deg,#4c6fff,#8b5cf6);color:white;box-shadow:0 7px 22px #5d63ff40}
.form-panel[hidden]{display:none}label{display:block;font-size:12px;color:#d9e2f6;font-weight:700;margin:15px 0 7px}input{width:100%;padding:14px 15px;border-radius:11px;border:1px solid #ffffff20;background:#080e20b8;color:#fff;font-size:14px;outline:none;transition:border .2s,box-shadow .2s}input::placeholder{color:#71809f}input:focus{border-color:var(--cyan);box-shadow:0 0 0 3px #69e6ff18}.submit{width:100%;border:0;border-radius:11px;padding:15px;margin-top:21px;background:linear-gradient(100deg,#4f70ff,#9667ff);color:white;font-weight:800;font-size:14px;cursor:pointer;box-shadow:0 12px 28px #5d63ff38;transition:transform .2s,filter .2s}.submit:hover{transform:translateY(-2px);filter:brightness(1.12)}.sub{color:var(--muted);font-size:13px;margin:7px 0 0}.alert{padding:12px 14px;border-radius:11px;background:#4c1728;color:#ffc4d2;font-size:13px;margin-bottom:15px;border:1px solid #ff8ba444}.notice{background:#103b34;color:#a8ffe0;border-color:#67efbf55}.hint{font-size:11px;color:#8290ad;line-height:1.6;margin:17px 0 0}.auth-foot{display:flex;justify-content:space-between;gap:10px;color:#8491ad;font-size:10px;margin-top:22px;border-top:1px solid var(--line);padding-top:16px}.footer{text-align:center;color:#6f7c99;font-size:11px;padding:0 20px 30px}.footer span{color:#9b8cff}
@media(max-width:900px){.shell{grid-template-columns:1fr;max-width:650px;margin-top:10px;gap:25px}.hero{padding:12px 0}.visual-stage{max-width:100%}.auth-card{order:2}.top-links{gap:12px}.top-links .top-pill{display:none}}
@media(max-width:560px){.topbar{padding:18px 5%}.top-links a:not(.top-pill){display:none}.shell{width:90%;margin:10px auto 45px}.hero{padding:8px 0}h1{font-size:43px;letter-spacing:-2px}.lead{font-size:14px}.visual-img{height:190px;transform:none}.float-card{right:8px;bottom:10px}.auth-card{padding:22px 18px;border-radius:20px}.auth-head h2{font-size:22px}.feature{font-size:11px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important}}
</style>
</head>
<body>
<header class="topbar">
<a class="brand" href="index.php"><span class="brand-mark">✦</span><span>CampusSecure<small>STUDENT PROJECT PORTAL</small></span></a>
<nav class="top-links"><a href="#features">Features</a><a href="#signin" class="top-pill">Student access ↗</a></nav>
</header>
<main class="shell" id="features">
<section class="hero">
<div class="eyebrow"><span class="pulse"></span> Your campus. Your secure space.</div>
<h1>Build your future.<br><span class="gradient">Keep it secure.</span></h1>
<p class="lead">A modern student project portal designed to keep your account protected while you focus on learning, creating and achieving more.</p>
<div class="feature-row"><span class="feature"><b>✦</b> Secure authentication</span><span class="feature"><b>◈</b> Private student space</span><span class="feature"><b>⌁</b> Smart session security</span></div>
<div class="visual-stage" id="visualStage">
<img class="visual-img" id="heroImage" src="https://images.unsplash.com/photo-1523240795612-9a054b0db644?auto=format&fit=crop&w=1100&q=85" alt="University students collaborating on a project">
<div class="visual-glow"></div><div class="float-card"><strong>01 / CAMPUS</strong>Learn · Create · Grow</div>
</div>
</section>
<section class="auth-card" id="signin">
<div class="auth-head"><div><h2>Welcome, student</h2><p class="sub">Access your secure project workspace.</p></div><span class="secure-tag">● PROTECTED</span></div>
<?php if ($notice): ?><div class="alert notice"><?= e($notice) ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert"><?= e($error) ?></div><?php endif; ?>
<div class="tabs"><button type="button" id="loginTab" class="active" onclick="showPanel('login')">Sign in</button><button type="button" id="registerTab" onclick="showPanel('register')">Create account</button></div>
<div id="loginPanel" class="form-panel">
<form method="post" action="index.php" autocomplete="on">
<input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="login">
<label for="loginEmail">Student email</label><input id="loginEmail" type="email" name="email" maxlength="190" placeholder="you@example.com" required autocomplete="email">
<label for="loginPassword">Password</label><input id="loginPassword" type="password" name="password" placeholder="Enter your password" required autocomplete="current-password">
<button class="submit" type="submit">Enter student workspace&nbsp; →</button>
</form>
</div>
<div id="registerPanel" class="form-panel" hidden>
<form method="post" action="index.php" autocomplete="on">
<input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>"><input type="hidden" name="action" value="register">
<label for="username">Student username</label><input id="username" name="username" minlength="3" maxlength="30" pattern="[A-Za-z0-9_]+" placeholder="e.g. student_01" required autocomplete="username">
<label for="registerEmail">Email address</label><input id="registerEmail" type="email" name="email" maxlength="190" placeholder="you@example.com" required autocomplete="email">
<label for="registerPassword">Create password</label><input id="registerPassword" type="password" name="password" minlength="10" maxlength="72" placeholder="At least 10 characters" required autocomplete="new-password">
<button class="submit" type="submit">Create secure account&nbsp; →</button>
</form>
</div>
<p class="hint">🔒 Your password is stored as a hash. Your session automatically expires after 15 minutes of inactivity.</p>
<div class="auth-foot"><span>PHP · MySQL · XAMPP</span><span>Student practical project</span></div>
</section>
</main>
<footer class="footer">Designed for student innovation · <span>CampusSecure</span> © <?= date('Y') ?></footer>
<script nonce="<?= e($cspNonce) ?>">
function showPanel(which){
 const login=which==='login';
 document.getElementById('loginPanel').hidden=!login;
 document.getElementById('registerPanel').hidden=login;
 document.getElementById('loginTab').classList.toggle('active',login);
 document.getElementById('registerTab').classList.toggle('active',!login);
}
(function(){
 const root=document.documentElement, stage=document.getElementById('visualStage'), img=document.getElementById('heroImage'), card=document.querySelector('.auth-card');
 const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 if(reduced)return;
 window.addEventListener('pointermove',e=>{
   root.style.setProperty('--mx',e.clientX+'px');root.style.setProperty('--my',e.clientY+'px');
 },{passive:true});
 if(stage&&img){
  stage.addEventListener('pointermove',e=>{
   const r=stage.getBoundingClientRect(),x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;
   img.style.transform=`rotateY(${x*13-2}deg) rotateX(${-y*10+2}deg) scale(1.025)`;
  });
  stage.addEventListener('pointerleave',()=>img.style.transform='rotateY(-7deg) rotateX(3deg)');
 }
 if(card){
  card.addEventListener('pointermove',e=>{
   const r=card.getBoundingClientRect();
   card.style.setProperty('--cx',(e.clientX-r.left)+'px');card.style.setProperty('--cy',(e.clientY-r.top)+'px');
  });
 }
})();
</script>
</body></html>
