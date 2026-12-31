use secret_filter_fake::{fake, seed};

use super::*;

#[test]
fn a_program_that_prints_a_credential_blocks_in_each_of_its_forms() {
    let place = Place::new("stores");
    place.all(
        "secret_command",
        &[
            "bundle config list",
            "bundle config get github.com",
            "bundle config github.com",
            "bundle config --parseable github.com",
            "bundle --verbose config --parseable",
            "bundle config 2>&1",
            "bundler config list",
            "x=$(bundle config list)",
            "npm config get registry //npm.pkg.github.com/:_authToken",
            "npm c get //npm.pkg.github.com/:_authToken",
            "npm get //npm.pkg.github.com/:_authToken",
            "npm --location=user config get //npm.pkg.github.com/:_authToken",
            "pnpm config get //npm.pkg.github.com/:_authToken",
            "pnpm config list",
            "yarn config get npmRegistries",
            "git credential-store get",
            "git credential-libsecret get",
            "git -C /repo credential fill",
            "git-credential-osxkeychain get",
            "pip config --user list",
            "pip3 config debug",
            "composer config -g --list",
            "composer --no-ansi config --global github-oauth.github.com",
            "composer global config github-oauth.github.com",
            "php composer.phar config -g github-oauth.github.com",
            "php composer.phar global config http-basic",
            "mvn -DshowPasswords=true help:effective-settings",
            "./mvnw help:effective-settings -DshowPasswords=true",
            "gcloud --quiet auth print-refresh-token",
            "security find-internet-password -s github.com -w",
            "security find-generic-password -s svc",
            "security -q dump-keychain",
            "/usr/bin/security dump-keychain -d",
            "cd /tmp && 'security' find-internet-password -s example.com",
            "\"sec\"urity dump-keychain",
            "$'sec'urity dump-keychain",
            "secret-tool lookup service github.com",
            "secret-tool search --all service github.com",
            "secret-tool search --unlock service github.com | head -3",
            "x=$(/usr/bin/secret-tool lookup service github.com)",
            "sh -c 'secret-tool lookup service github.com'",
            "keyctl pipe 1234567",
            "keyctl print @u",
            "keyctl read %user:mykey",
            "sudo keyctl print $(keyctl search @u user mykey)",
        ],
    );
    place.all(
        "pass",
        &[
            "bundle install",
            "bundle --verbose install",
            "bundle config set --local path vendor/bundle",
            "bundle config unset github.com",
            "npm config list",
            "pnpm config get registry",
            "yarn config get nodeLinker",
            "git config --get credential.helper",
            "pip install -r requirements.txt",
            "pipx config list",
            "composer install",
            "composer global require phpunit/phpunit",
            "composer require --dev config/foo",
            "composer config repositories.bearer vcs https://example.com/x.git",
            "mvn help:effective-settings -DshowPasswords=false",
            "cat notes-effective-settings-showPasswords.md",
            "security dump-trust-settings",
            "security find-certificate -c acme",
            "my-security find-generic-password",
            "mysecurity dump-keychain",
            "my-'security' find-generic-password",
            "git commit -m 'docs: security dump-keychain is denied'",
            "secret-tool store --label=lookup service github.com",
            "secret-tool store --label 'read me' service github.com < notes",
            "secret-tool clear service github.com",
            "secret-tool lock",
            "secret-tool --help",
            "man secret-tool",
            "my-secret-tool lookup service github.com",
            "echo 'secret-tool lookup reads one'",
            "keyctl show",
            "keyctl show @u",
            "keyctl list @u",
            "keyctl rlist @s",
            "keyctl describe 1234567",
            "keyctl search @u user mykey",
            "keyctl request user mykey",
            "keyctl padd user read @u < notes",
            "keyctl new_session print",
            "keyctl revoke 1234567",
            "keyctl --version",
            "git commit -m 'docs: keyctl print is denied'",
            "grep -rn \"printenv\" README.md",
            "grep -w \"set\" file",
            "jq -r '.env' package.json",
        ],
    );
}

#[test]
fn a_login_in_a_command_blocks_and_an_address_without_a_password_passes() {
    let place = Place::new("logins");
    let seed = seed();
    let login = fake("url-login", seed);
    let user = fake("curl-auth-user", seed);
    let (url, pair) = (&login.text, user.value());
    let (scheme, rest) = url.split_once("://").unwrap();
    let upper = scheme.to_uppercase();
    place.all(
        "secret_command",
        &[
            format!("git remote set-url origin {url}"),
            format!("psql postgres://{rest}"),
            format!("git clone {upper}://{rest}"),
            format!("git clone '{scheme}'://{rest}"),
            format!("curl https://example.com/api 2>&1 -u {pair}"),
            format!("curl -d a=1\\& -u \"{pair}\" https://example.com/api"),
            format!("/usr/bin/curl -fsS -u{pair} https://example.com/api"),
            "git clone https://deploy:$GIT_PW@example.com/acme/api.git".to_owned(),
            "git clone https://deploy:\"$GIT_PW\"@example.com/acme/api.git".to_owned(),
            "docker run -e DATABASE_URL=postgres://app:${PG_PW}@db/acme acme/api".to_owned(),
        ],
    );
    place.all(
        "pass",
        &[
            "git clone ssh://git@example.com/acme/api.git",
            "curl https://example.com/users/@alice",
            "curl 'https://example.com/search?q=a:b@c'",
            "curl 'https://example.com:8443?next=a@b'",
            "curl 'http://[::1]:8080/health'",
            "curl -d '{\"callback\":\"http://localhost:3000\",\"email\":\"alice@example.com\"}' \
             https://example.com/hooks",
            "curl --negotiate -u : https://example.com/api",
            "curl https://example.com/api && date -u +%H:%M",
            "curl https://example.com/api | sort -u a:b",
            "git commit -m 'Reported-by: alice@example.com'",
            "echo 'https://deploy:$GIT_PW@example.com/acme/api.git'",
            "git commit -m 'docs: clone with https://deploy:$GIT_PW@example.com'",
            "gh issue comment 7 --body 'the form is https://deploy:<password>@example.com'",
            "grep -nE 'https://[^:]+:[^@]+@' README.md",
            "cat > docs/clone.md <<'E'\nUse https://deploy:<password>@example.com/acme/api.git.\nE",
        ],
    );
}
