-- WebAuthn in-memory store
-- This is intentionally simple and per-worker. Lab / PoC only.

local _M = {}

local ngx    = require "ngx"
local json   = require "cjson.safe"
local errors = require "resty-webauthn.error_handling"

-- credential_id (string) -> record table
local registered   = {}
-- challenge_id (string) -> record table
local pending_reg  = {}
local pending_auth = {}

local function log_debug(tag, data)
    errors.log_json({ webauthn_store = tag, data = data })
end

function _M.add_registered(credential_id, record)
    registered[credential_id] = record
    log_debug("add_registered", { credential_id = credential_id, record = record })
end

function _M.get_registered(credential_id)
    return registered[credential_id]
end

function _M.get_all_credential_ids()
    local list = {}
    for id, _ in pairs(registered) do
        list[#list + 1] = id
    end
    return list
end

function _M.save_pending_reg(challenge_id, data)
    pending_reg[challenge_id] = data
    log_debug("save_pending_reg", { challenge_id = challenge_id, data = data })
end

function _M.consume_pending_reg(challenge_id)
    local data = pending_reg[challenge_id]
    pending_reg[challenge_id] = nil
    log_debug("consume_pending_reg", { challenge_id = challenge_id, data = data })
    return data
end

function _M.save_pending_auth(challenge_id, data)
    pending_auth[challenge_id] = data
    log_debug("save_pending_auth", { challenge_id = challenge_id, data = data })
end

function _M.consume_pending_auth(challenge_id)
    local data = pending_auth[challenge_id]
    pending_auth[challenge_id] = nil
    log_debug("consume_pending_auth", { challenge_id = challenge_id, data = data })
    return data
end

return _M
