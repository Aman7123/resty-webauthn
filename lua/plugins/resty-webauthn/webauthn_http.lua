-- WebAuthn HTTP helpers
-- Wires /webauthn/* JSON endpoints into cookie + store.
-- NOTE: no real FIDO2 verification yet - lab only.

local _M = {}

local ngx    = require "ngx"
local cjson  = require "cjson.safe"
local utils  = require "resty-webauthn.utils"
local env    = require "resty-webauthn.env"
local cookie = require "resty-webauthn.cookie_management"
local store  = require "resty-webauthn.webauthn_store"
local errors = require "resty-webauthn.error_handling"

local function read_json_body()
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    if not data then
        return nil, "empty body"
    end
    local tbl, err = cjson.decode(data)
    if not tbl then
        return nil, "invalid json: " .. (err or "unknown")
    end
    return tbl
end

local function send_json(status, tbl)
    ngx.status = status
    ngx.header["Content-Type"] = "application/json"
    ngx.say(cjson.encode(tbl))
    return ngx.exit(status)
end

local function b64url_encode(str)
    local b64 = ngx.encode_base64(str)
    b64 = b64:gsub("+", "-"):gsub("/", "_"):gsub("=", "")
    return b64
end

local function random_bytes(len)
    -- reuse your nonce helper as entropy source
    local nonce = utils.generate_nonce()
    if #nonce < len then
        while #nonce < len do
            nonce = nonce .. utils.generate_nonce()
        end
    end
    return nonce:sub(1, len)
end

local function new_challenge()
    local raw = random_bytes(32)
    return b64url_encode(raw)
end

local function new_id()
    local raw = random_bytes(16)
    return b64url_encode(raw)
end

local function get_rp_id_and_origin()
    local host   = ngx.var.host or "localhost"
    local scheme = ngx.var.scheme or "https"
    local origin = scheme .. "://" .. host
    -- For now bind rpId to exact host
    return host, origin
end

-- ---------- Registration ----------

function _M.handle_reg_start()
    local body, err = read_json_body()
    if not body then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = err })
    end

    local description       = body.description or ""
    local rp_id, origin     = get_rp_id_and_origin()
    local challenge         = new_challenge()
    local challenge_id      = new_id()
    local user_id_bytes     = "gateway-user"   -- single pseudo user model
    local user_id_b64       = b64url_encode(user_id_bytes)

    local publicKey = {
        rp = {
            id   = rp_id,
            name = "Gateway"
        },
        user = {
            id          = user_id_b64,
            name        = "gateway-user",
            displayName = "Gateway User"
        },
        challenge = challenge,
        pubKeyCredParams = {
            { type = "public-key", alg = -7 },   -- ES256
            { type = "public-key", alg = -257 }, -- RS256
        },
        authenticatorSelection = {
            residentKey        = "discouraged",
            requireResidentKey = false,
            userVerification   = "discouraged",
        },
        timeout     = 60000,
        attestation = "none",
    }

    store.save_pending_reg(challenge_id, {
        challenge   = challenge,
        description = description,
        rp_id       = rp_id,
        origin      = origin,
        created_at  = ngx.now(),
    })

    return send_json(ngx.HTTP_OK, {
        ok           = true,
        challenge_id = challenge_id,
        publicKey    = publicKey,
    })
end

function _M.handle_reg_finish()
    local body, err = read_json_body()
    if not body then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = err })
    end

    local challenge_id = body.challenge_id
    local credential   = body.credential

    if not challenge_id or not credential or not credential.id or not credential.response then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = "missing fields" })
    end

    local pending = store.consume_pending_reg(challenge_id)
    if not pending then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = "unknown or expired challenge" })
    end

    -- No real FIDO2 verification yet - we just stash the whole credential
    local credential_id = credential.id

    local record = {
        credential_id  = credential_id,
        description    = pending.description,
        rp_id          = pending.rp_id,
        origin         = pending.origin,
        created_at     = pending.created_at,
        raw_credential = credential, -- full payload kept for later hardening
        sign_count     = 0,
    }

    store.add_registered(credential_id, record)

    errors.log_json({
        webauthn      = "registration_success",
        credential_id = credential_id,
        description   = pending.description,
    })

    return send_json(ngx.HTTP_OK, { ok = true })
end

-- ---------- Authentication ----------

function _M.handle_auth_start()
    -- body not required, but read to be tolerant
    read_json_body()

    local rp_id, _     = get_rp_id_and_origin()
    local challenge    = new_challenge()
    local challenge_id = new_id()

    local cred_ids = store.get_all_credential_ids()
    if #cred_ids == 0 then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = "no credentials registered" })
    end

    local allowCredentials = {}
    for _, id in ipairs(cred_ids) do
        allowCredentials[#allowCredentials + 1] = {
            type = "public-key",
            id   = id,
        }
    end

    local publicKey = {
        challenge        = challenge,
        rpId             = rp_id,
        timeout          = 60000,
        allowCredentials = allowCredentials,
        userVerification = "discouraged",
    }

    store.save_pending_auth(challenge_id, {
        challenge  = challenge,
        rp_id      = rp_id,
        created_at = ngx.now(),
    })

    return send_json(ngx.HTTP_OK, {
        ok           = true,
        challenge_id = challenge_id,
        publicKey    = publicKey,
    })
end

function _M.handle_auth_finish()
    local body, err = read_json_body()
    if not body then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = err })
    end

    local challenge_id = body.challenge_id
    local credential   = body.credential

    if not challenge_id or not credential or not credential.id or not credential.response then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = "missing fields" })
    end

    local pending = store.consume_pending_auth(challenge_id)
    if not pending then
        return send_json(ngx.HTTP_BAD_REQUEST, { ok = false, error = "unknown or expired challenge" })
    end

    local credential_id = credential.id
    local record        = store.get_registered(credential_id)
    if not record then
        return send_json(ngx.HTTP_UNAUTHORIZED, { ok = false, error = "unknown credential" })
    end

    -- TODO: real WebAuthn verification here.
    errors.log_json({
        webauthn      = "auth_success",
        credential_id = credential_id,
    })

    -- Build cookie using credential_id as the payload
    local http_cookie, err_code, err_msg = cookie.build_http_cookie(credential_id)
    if not http_cookie then
        return send_json(err_code or ngx.HTTP_INTERNAL_SERVER_ERROR, {
            ok    = false,
            error = err_msg or "failed to build cookie",
        })
    end

    ngx.header["Set-Cookie"] = http_cookie

    return send_json(ngx.HTTP_OK, { ok = true })
end

return _M
