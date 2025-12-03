-- Registration Display
-- Primitive SPA page for WebAuthn registration

local _M = {}

local ngx     = require "ngx"
local env     = require "resty-webauthn.env"
local utils   = require "resty-webauthn.utils"
local favicon = require "resty-webauthn.favicon"

local script_block = [[
    async function webauthnRegister() {
        const errorAlert   = document.getElementById('error-alert');
        const successAlert = document.getElementById('success-alert');
        function showError(msg) {
            if (successAlert) successAlert.classList.add('d-none');
            if (!errorAlert) return;
            errorAlert.classList.remove('d-none');
            errorAlert.innerText = msg;
        }
        function showSuccess(msg) {
            if (errorAlert) errorAlert.classList.add('d-none');
            if (!successAlert) return;
            successAlert.classList.remove('d-none');
            successAlert.innerText = msg;
        }

        const descInput   = document.getElementById('description');
        const description = descInput ? descInput.value : '';
        if (!description) {
            showError('Please enter a description for this key.');
            return;
        }

        let startResp;
        try {
            startResp = await fetch('/webauthn/reg/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ description: description })
            });
        } catch (e) {
            showError('Failed to contact server to start registration.');
            return;
        }

        if (!startResp.ok) {
            showError('Server rejected registration start.');
            return;
        }

        const startJson = await startResp.json();
        if (!startJson.ok || !startJson.publicKey || !startJson.challenge_id) {
            showError(startJson.error || 'Server did not return registration options.');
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
        if (pubKey.user && typeof pubKey.user.id === 'string') {
            pubKey.user.id = b64urlToArrayBuffer(pubKey.user.id);
        }

        let cred;
        try {
            cred = await navigator.credentials.create({ publicKey: pubKey });
        } catch (e) {
            showError('WebAuthn registration cancelled or failed.');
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
                attestationObject: bufToB64(cred.response.attestationObject)
            }
        };

        let finishResp;
        try {
            finishResp = await fetch('/webauthn/reg/finish', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    challenge_id: startJson.challenge_id,
                    credential:   credential
                })
            });
        } catch (e) {
            showError('Failed to contact server to finish registration.');
            return;
        }

        if (!finishResp.ok) {
            showError('Server rejected registration.');
            return;
        }

        const finishJson = await finishResp.json();
        if (!finishJson.ok) {
            showError(finishJson.error || 'Registration failed.');
            return;
        }

        showSuccess('Registration successful. You can now close this page and use the login gate.');
    }

    document.addEventListener('DOMContentLoaded', function() {
        var btn = document.getElementById('webauthn-register-btn');
        if (btn) {
            btn.addEventListener('click', function() {
                webauthnRegister();
            });
        } else {
            console.error('webauthn-register-btn not found');
        }
    });
]]

local html_body = [[
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{{NAME}} Registration</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,{{favicon}}">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" integrity="sha384-9ndCyUaIbzAi2FUVXJi0CjmCapSmO7SnpJef0486qhLnuZ2cdeRhO02iuK6FUUVM" crossorigin="anonymous">
</head>
<body class="bg-dark text-light">
    <div class="container">
        <div class="row justify-content-center align-items-center min-vh-100">
            <div class="col-12 col-sm-10 col-md-8 col-lg-6 col-xl-5">
                <div id="error-alert" class="alert alert-danger d-none" role="alert"></div>
                <div id="success-alert" class="alert alert-success d-none" role="alert"></div>
                <div class="card bg-secondary border-0 shadow">
                    <div class="card-body">
                        <h2 class="mb-4 text-center">{{NAME}} Registration</h2>
                        <div class="mb-3">
                            <label for="description" class="form-label">Description for this key</label>
                            <input type="text" id="description" class="form-control" placeholder="e.g. Aaron-Yubi-1" autofocus>
                        </div>
                        <div class="d-grid gap-2">
                            <button id="webauthn-register-btn" class="btn btn-primary" type="button">
                                Register key
                            </button>
                        </div>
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

local function format_body(i, scrpt_blok)
    local res = i
    res = res:gsub("{{name}}", env.key)
    res = res:gsub("{{NAME}}", env.key:upper())
    res = res:gsub("{{favicon}}", favicon.image)
    res = res:gsub("{{ip}}", ngx.var.remote_addr or "")
    res = res:gsub("{{year}}", utils.get_current_year())
    if scrpt_blok then
        res = res:gsub("{{script}}", scrpt_blok)
    else
        res = res:gsub("{{script}}", "")
    end
    return res
end

function _M.display_registration_page()
    local modified_script = format_body(script_block)
    local modified_html   = format_body(html_body, modified_script)

    ngx.header.content_type = "text/html"
    ngx.status              = ngx.HTTP_OK
    ngx.say(modified_html)
    return ngx.exit(ngx.HTTP_OK)
end

return _M
