-- Login Display
-- The login code and prompt engine (WebAuthn version)

local _M = {}

local ngx     = require "ngx"
local env     = require "resty-webauthn.env"
local utils   = require "resty-webauthn.utils"
local favicon = require "resty-webauthn.favicon"

local script_block = [[
    async function webauthnLogin() {
        const errorAlert = document.getElementById('error-alert');
        function showError(msg) {
            if (!errorAlert) return;
            errorAlert.classList.remove('d-none');
            errorAlert.innerText = msg;
        }

        // Start auth
        let startResp;
        try {
            startResp = await fetch('/webauthn/auth/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '{}'
            });
        } catch (e) {
            showError('Failed to contact server to start WebAuthn login.');
            return;
        }

        if (!startResp.ok) {
            showError('Server rejected WebAuthn start request.');
            return;
        }

        const startJson = await startResp.json();
        if (!startJson.ok || !startJson.publicKey || !startJson.challenge_id) {
            showError(startJson.error || 'Server did not return WebAuthn options.');
            return;
        }

        function b64urlToArrayBuffer(b64url) {
            const padding = '='.repeat((4 - (b64url.length %% 4)) %% 4);
            const base64  = (b64url + padding).replace(/-/g, '+').replace(/_/g, '/');
            const raw     = atob(base64);
            const bytes   = new Uint8Array(raw.length);
            for (let i = 0; i < raw.length; ++i) {
                bytes[i] = raw.charCodeAt(i);
            }
            return bytes.buffer;
        }

        const pubKey = startJson.publicKey;
        if (typeof pubKey.challenge === 'string') {
            pubKey.challenge = b64urlToArrayBuffer(pubKey.challenge);
        }
        if (Array.isArray(pubKey.allowCredentials)) {
            for (let i = 0; i < pubKey.allowCredentials.length; i++) {
                const cred = pubKey.allowCredentials[i];
                if (typeof cred.id === 'string') {
                    cred.id = b64urlToArrayBuffer(cred.id);
                }
            }
        }

        let cred;
        try {
            cred = await navigator.credentials.get({ publicKey: pubKey });
        } catch (e) {
            showError('WebAuthn login cancelled or failed.');
            return;
        }

        function bufToB64(buf) {
            const bytes = new Uint8Array(buf);
            let binary  = '';
            for (let i = 0; i < bytes.byteLength; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        }

        const credential = {
            id:   cred.id,
            type: cred.type,
            rawId: bufToB64(cred.rawId),
            response: {
                clientDataJSON:    bufToB64(cred.response.clientDataJSON),
                authenticatorData: bufToB64(cred.response.authenticatorData),
                signature:         bufToB64(cred.response.signature),
                userHandle:        cred.response.userHandle ? bufToB64(cred.response.userHandle) : null
            }
        };

        let finishResp;
        try {
            finishResp = await fetch('/webauthn/auth/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    challenge_id: startJson.challenge_id,
                    credential:   credential
                })
            });
        } catch (e) {
            showError('Failed to contact server to finish WebAuthn login.');
            return;
        }

        if (!finishResp.ok) {
            showError('Server rejected WebAuthn login.');
            return;
        }

        const finishJson = await finishResp.json();
        if (!finishJson.ok) {
            showError(finishJson.error || 'WebAuthn login failed.');
            return;
        }

        // Cookie has been set by the server, reload to continue through gateway
        window.location.reload();
    }

    document.addEventListener('DOMContentLoaded', function() {
        var btn = document.getElementById('webauthn-login-btn');
        if (btn) {
            btn.addEventListener('click', function() {
                webauthnLogin();
            });
        } else {
            console.error('webauthn-login-btn not found');
        }
    });
]]

local html_body = [[
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{{NAME}} Login</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,{{favicon}}">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" integrity="sha384-9ndCyUaIbzAi2FUVXJi0CjmCapSmO7SnpJef0486qhLnuZ2cdeRhO02iuK6FUUVM" crossorigin="anonymous">
</head>
<body class="bg-dark text-light">
    <div class="container">
        <div class="row justify-content-center align-items-center min-vh-100">
            <div class="col-12 col-sm-10 col-md-8 col-lg-6 col-xl-5">
                <div id="error-alert" class="alert alert-danger d-none" role="alert">{{error}}</div>
                <div class="card bg-secondary border-0 shadow">
                    <div class="card-body text-center">
                        <h2 class="mb-4">{{NAME}} Login</h2>
                        <p class="mb-4">
                            Click the button below to login with your security key or passkey.
                        </p>
                        <button id="webauthn-login-btn" class="btn btn-success btn-block" type="button">
                            Login with security key / passkey
                        </button>
                    </div>
                    <div class="card-footer text-muted text-center">
                        Copyright AAR &copy; {{year}}<br>
                        Your IP: {{ip}}
                    </div>
                </div>
            </div>
        </div>
    </div>
    <script>{{script}}</script>
</body>
</html>
]]

local function format_body(i, error_text, scrpt_blok)
    local res = i
    res = res:gsub("{{name}}", env.key)
    res = res:gsub("{{NAME}}", env.key:upper())
    res = res:gsub("{{length}}", env.key_length or "")
    res = res:gsub("{{favicon}}", favicon.image)
    res = res:gsub("{{ip}}", ngx.var.remote_addr or "")
    res = res:gsub("{{year}}", utils.get_current_year())
    if error_text then
        res = res:gsub("{{error}}", error_text)
    else
        res = res:gsub("{{error}}", "")
    end
    if scrpt_blok then
        res = res:gsub("{{script}}", scrpt_blok)
    else
        res = res:gsub("{{script}}", "")
    end
    return res
end

function _M.display_login_portal(err_code, err_msg)
    local res_status = err_code or ngx.HTTP_OK

    local modified_script = format_body(script_block)
    local modified_html   = format_body(html_body, err_msg, modified_script)

    if err_msg and err_msg ~= "" then
        modified_html = modified_html:gsub('id="error%-alert" class="alert alert-danger d%-none"', 'id="error-alert" class="alert alert-danger"')
    end

    ngx.header.content_type = "text/html"
    ngx.status              = res_status
    ngx.say(modified_html)
    return ngx.exit(ngx.HTTP_OK)
end

return _M
