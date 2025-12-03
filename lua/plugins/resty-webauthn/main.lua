-- Core
-- Run these file to execute the plugin
--

local ngx    = require "ngx"
local string = require "string"
local env    = require "resty-webauthn.env"
local login  = require "resty-webauthn.login_page"
local process = require "resty-webauthn.request_processes"
local utils   = require "resty-webauthn.utils"
local webauthn_http = require "resty-webauthn.webauthn_http"
local register_page = require "resty-webauthn.registration_page"

local function run()
    -- First line hit in the code "plugin"
    local uri    = ngx.var.uri
    local method = ngx.req.get_method()

    -- WebAuthn JSON endpoints
    if uri == "/webauthn/reg/start" and method == "POST" then
        return webauthn_http.handle_reg_start()
    elseif uri == "/webauthn/reg/finish" and method == "POST" then
        return webauthn_http.handle_reg_finish()
    elseif uri == "/webauthn/auth/start" and method == "POST" then
        return webauthn_http.handle_auth_start()
    elseif uri == "/webauthn/auth/finish" and method == "POST" then
        return webauthn_http.handle_auth_finish()
    elseif uri == "/register" and method == "GET" then
        -- primitive registration SPA
        return register_page.display_registration_page()
    end

    -- Grab cookie in all other requests
    local auth_cookie = ngx.var["cookie_" .. env.cookie_name]

    local request
    if method == "POST" and uri == "/" then
        ngx.req.read_body()
        local err
        request, err = ngx.req.get_post_args()
        if not request then
            local display_err = string.format("Failed: %s", err)
            ngx.log(ngx.ERR, display_err)
            login.display_login_portal(ngx.HTTP_BAD_REQUEST, display_err)
        end
    end

    if request and request[env.key] then
        local build_cookie, post_err_code, post_err = process.handle_post_request(request)
        if not build_cookie then
            local display_err = post_err_code .. " - " .. post_err
            ngx.log(ngx.ERR, display_err)
            login.display_login_portal(post_err_code, display_err)
        end
        ngx.header["Location"]   = utils.location_header_build()
        ngx.header["Set-Cookie"] = build_cookie
        ngx.status               = ngx.HTTP_MOVED_TEMPORARILY
        ngx.exit(ngx.HTTP_OK)
    else
        if auth_cookie then
            local handle_cookie, cook_err_code, cook_err = process.handle_existing_cookie(auth_cookie)
            if not handle_cookie then
                local display_err = cook_err_code .. " - " .. cook_err
                ngx.log(ngx.ERR, display_err)
                login.display_login_portal(cook_err_code, display_err)
            end
            ngx.header["Set-Cookie"] = handle_cookie
        else
            login.display_login_portal()
        end
    end
end

run()
